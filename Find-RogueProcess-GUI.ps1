#Requires -Version 5.1
<#
  Find-RogueProcess-GUI.ps1  -  AI Rogue Process Detector (WinForms GUI)
  Author  : RichardEspiritu
  Version : 1.0 (2026-12-13)

  A read-only desktop front end for Find-RogueProcess.ps1 (must sit in the same folder). The scan engine is
  that script, run in a background runspace, so detection logic lives in exactly one place.

  READ-ONLY: this tool never stops, suspends or changes anything. The "Copy stop command" buttons only put a
  GUARDED command on the clipboard, after a confirmation, for you to paste and run yourself. The copied
  command re-checks the PID's start time and refuses if the PID now belongs to a different process.
  Footprint: writes no file unless you press "Save report..." and pick a path (the path is shown afterwards).

  Test gates (unit/smoke-testable with no display):
    $env:ROGUEGUI_NOLAUNCH = '1'   dot-source to load the pure functions only; returns before any window
    $env:ROGUEGUI_NOSHOW   = '1'   build the whole form headlessly, skip ShowDialog (smoke test)

  Run:  powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess-GUI.ps1
        (or pwsh). Relaunches itself in STA if needed. Admin optional (more coverage when elevated).
#>

# --- test-hook flags + self path (resolved in the body, never in a param default) ---
$Script:NoLaunch = [bool]$env:ROGUEGUI_NOLAUNCH
$Script:NoShow   = [bool]$env:ROGUEGUI_NOSHOW
$Script:SelfPath = $PSCommandPath
if ([string]::IsNullOrWhiteSpace($Script:SelfPath)) { $Script:SelfPath = $MyInvocation.MyCommand.Path }
$Script:HerePath    = (Get-Location).Path; if ($Script:SelfPath) { $Script:HerePath = Split-Path -Parent $Script:SelfPath }
$Script:ScannerPath = Join-Path $Script:HerePath 'Find-RogueProcess.ps1'

# --- STA / ISE self-relaunch (WinForms + clipboard need STA; skipped under either test gate) ---
$inIse = ($Host.Name -eq 'Windows PowerShell ISE Host')
$isSta = ([System.Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA')
if (-not $Script:NoLaunch -and -not $Script:NoShow -and ($inIse -or -not $isSta)) {
    $exe = (Get-Process -Id $PID).Path
    if ($inIse -or -not $exe -or $exe -match 'powershell_ise') { $exe = 'powershell.exe' }
    Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-NoLogo', '-Sta', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $Script:SelfPath + '"')) -WindowStyle Hidden | Out-Null
    return
}

# ================================ PURE WORKERS ===================================
# No WinForms objects here: everything below up to GATE 1 is testable windowless.

function Global:Get-RogueScannerText {
    # Reads Find-RogueProcess.ps1 and rewrites its top-of-file setting lines (e.g. $WatchMode = $true).
    # Throws if a setting is not found exactly once, so a scanner/GUI version mismatch fails loudly.
    param([Parameter(Mandatory = $true)][string]$Path, [hashtable]$Overrides = @{})
    if (-not (Test-Path -LiteralPath $Path)) { throw "Scanner not found: $Path (Find-RogueProcess.ps1 must be next to the GUI)." }
    $text = [IO.File]::ReadAllText($Path)
    foreach ($k in $Overrides.Keys) {
        $v = $Overrides[$k]
        if ($v -is [bool]) { $lit = '$' + ([string]$v).ToLower() }
        elseif ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal]) { $lit = [string]$v }
        else { $lit = "'" + ([string]$v -replace "'", "''") + "'" }
        $rx = '(?m)^(\$' + [regex]::Escape($k) + '\s*=\s*)(''[^'']*''|\S+)'
        $n = ([regex]::Matches($text, $rx)).Count
        if ($n -ne 1) { throw "Scanner setting `$$k found $n times (expected 1) - GUI and scanner versions do not match." }
        $text = [regex]::Replace($text, $rx, { param($m) $m.Groups[1].Value + $lit }.GetNewClosure())
    }
    return $text
}

function Global:Get-RogueScanOverrides {
    param([bool]$Watch, [int]$Samples = 2, [int]$IntervalSec = 5, [bool]$Signatures = $true, [bool]$Network = $true, [bool]$Persistence = $true, [bool]$Modules = $true)
    return @{ ReportPath = ''; EmitResults = $true; MinSeverity = 'Low'; WatchMode = $Watch; WatchSamples = $Samples; WatchIntervalSec = $IntervalSec; CheckSignatures = $Signatures; CheckNetwork = $Network; CheckPersistence = $Persistence; CheckModules = $Modules }
}

function Global:Start-RogueScanJob {
    # Starts the scanner in its own runspace (same process, in-memory, ExecutionPolicy Bypass for this runspace only).
    param([Parameter(Mandatory = $true)][string]$ScriptText)
    $iss = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    try { $iss.ExecutionPolicy = 'Bypass' } catch { }
    $rs = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
    $rs.Open()
    $ps = [PowerShell]::Create()
    $ps.Runspace = $rs
    $null = $ps.AddScript($ScriptText)
    $h = $ps.BeginInvoke()
    return [pscustomobject]@{ PS = $ps; RS = $rs; Handle = $h; Started = (Get-Date); InfoSeen = 0 }
}

function Global:Complete-RogueScanJob {
    # Collects the RogueScanResult object (or the error) and disposes the runspace.
    param([Parameter(Mandatory = $true)]$Job)
    $res = $null; $errs = New-Object System.Collections.Generic.List[string]
    try {
        $out = $Job.PS.EndInvoke($Job.Handle)
        foreach ($o in $out) { if ($o -and $o.PSObject.Properties['Resource'] -and $o.PSObject.Properties['Summary']) { $res = $o } }
    } catch { $errs.Add('Scan failed: ' + $_.Exception.Message) }
    foreach ($e in $Job.PS.Streams.Error) { $errs.Add('Scanner error: ' + $e.ToString()) }
    try { $Job.PS.Dispose() } catch { }
    try { $Job.RS.Close(); $Job.RS.Dispose() } catch { }
    return [pscustomobject]@{ Result = $res; Errors = @($errs) }
}

function Global:Invoke-RogueScanSync {
    # Windowless scan through the exact same path the GUI uses (tests + smoke).
    param([hashtable]$Overrides, [string]$ScannerPath)
    $job = Start-RogueScanJob -ScriptText (Get-RogueScannerText -Path $ScannerPath -Overrides $Overrides)
    $null = $job.Handle.AsyncWaitHandle.WaitOne()
    return (Complete-RogueScanJob -Job $job)
}

function Global:Get-RogueSelfIds {
    # This process and its ancestors: never offered for stopping.
    $ids = @{}; $c = $PID; $d = 0
    while ($c -and $d -lt 15 -and -not $ids.ContainsKey([int]$c)) {
        $ids[[int]$c] = $true
        $p = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$c" -ErrorAction SilentlyContinue
        if (-not $p) { break }
        $c = [int]$p.ParentProcessId; $d++
    }
    return $ids
}

function Global:Test-RogueProtectedProcess {
    # Returns a refusal reason, or '' when a stop command may be offered.
    param([string]$Name, [int]$Id, [hashtable]$SelfIds)
    $b = ($Name -replace '\.exe$', '').ToLower()
    if ($Id -le 4) { return 'PID 0 and 4 are the kernel (Idle / System).' }
    if ($SelfIds -and $SelfIds.ContainsKey($Id)) { return 'This is the detector itself or the shell/app that launched it.' }
    $critical = @('system', 'idle', 'registry', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'lsaiso', 'memcompression', 'memory compression', 'secure system', 'svchost', 'dwm', 'fontdrvhost', 'sihost', 'ctfmon', 'audiodg', 'msmpeng', 'mpdefendercoreservice', 'nissrv', 'securityhealthservice')
    if ($critical -contains $b) { return "$Name is a critical Windows or security process; stopping it can crash, log off or unprotect the machine." }
    return ''
}

function Global:Get-RogueCaution {
    param([string]$Name)
    $b = ($Name -replace '\.exe$', '').ToLower()
    if ($b -eq 'claude') { return 'CAUTION: this is the Claude app / Claude Code CLI - stopping it ends Claude sessions.' }
    if ($b -eq 'explorer') { return 'CAUTION: this is the Windows shell (taskbar/desktop). It normally restarts by itself.' }
    if ($b -eq 'msedgewebview2') { return 'CAUTION: embedded browser engine - may belong to Claude, Teams or Outlook.' }
    if (@('code', 'devenv', 'winword', 'excel', 'powerpnt', 'outlook', 'olk', 'onenote', 'notepad') -contains $b) { return 'CAUTION: an editor/Office app - unsaved work will be lost.' }
    return 'Unsaved work in this process (and its children, for a tree stop) will be lost.'
}

function Global:New-RogueKillCommand {
    # Builds a paste-safe one-liner that re-verifies the PID's name + start time before stopping it.
    param([Parameter(Mandatory = $true)][int]$Id, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][datetime]$Start, [bool]$Tree = $false)
    $pn = ($Name -replace '\.exe$', '') -replace "'", "''"
    $iso = $Start.ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [Globalization.CultureInfo]::InvariantCulture)
    $act = "Stop-Process -Id $Id -Force; 'Stopped $pn PID $Id'"
    if ($Tree) { $act = "taskkill.exe /PID $Id /T /F" }
    $hdr = "# AI Rogue Process Detector - guarded stop of $pn PID $Id (started $($Start.ToString('yyyy-MM-dd HH:mm:ss'))). Refuses if the PID was reused."
    $body = "`$p = Get-Process -Id $Id -ErrorAction SilentlyContinue; `$st = `$null; if (`$p) { try { `$st = `$p.StartTime } catch { } }; " +
            "if (-not `$p) { 'PID $Id has already exited - nothing to do' } elseif (`$p.ProcessName -ne '$pn') { 'PID $Id is now ' + `$p.ProcessName + ' - NOT stopped' } " +
            "elseif (-not `$st) { 'Cannot read the start time of PID $Id (try an elevated console) - NOT stopped' } " +
            "elseif ([math]::Abs((`$st - [datetime]'$iso').TotalSeconds) -gt 1) { 'PID $Id was reused by a different process - NOT stopped' } else { $act }"
    return ($hdr + "`r`n" + $body)
}

function Global:ConvertTo-RogueTable {
    param([object[]]$Findings, [ValidateSet('Resource', 'Security')][string]$Kind)
    $sevRank = @{ 'High' = 3; 'Medium' = 2; 'Low' = 1 }
    $confRank = @{ 'confirmed' = 3; 'suspicious' = 2; 'heuristic' = 1 }
    $dt = New-Object System.Data.DataTable
    if ($Kind -eq 'Resource') {
        foreach ($c in @(@('Idx', [int]), @('SevRank', [int]), @('Severity', [string]), @('Score', [int]), @('Process', [string]), @('PID', [int]), @('Tags', [string]), @('Why', [string]))) { [void]$dt.Columns.Add($c[0], $c[1]) }
    } else {
        foreach ($c in @(@('Idx', [int]), @('SevRank', [int]), @('ConfRank', [int]), @('Severity', [string]), @('Confidence', [string]), @('Check', [string]), @('Target', [string]), @('PID', [int]), @('Why', [string]))) { [void]$dt.Columns.Add($c[0], $c[1]) }
    }
    $i = 0
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { $i++; continue }
        $r = $dt.NewRow()
        $r['Idx'] = $i; $r['SevRank'] = [int]$sevRank[[string]$f.Sev]; $r['Severity'] = [string]$f.Sev; $r['Why'] = [string]$f.Why
        if ($Kind -eq 'Resource') {
            $r['Score'] = [int]$f.Score; $r['Process'] = [string]$f.Name; $r['PID'] = [int]$f.Id; $r['Tags'] = [string]$f.Tags
        } else {
            $r['ConfRank'] = [int]$confRank[[string]$f.Conf]; $r['Confidence'] = [string]$f.Conf; $r['Check'] = [string]$f.Title; $r['Target'] = [string]$f.Name
            if ([string]$f.Id -ne '-') { $r['PID'] = [int]$f.Id } else { $r['PID'] = [DBNull]::Value }
        }
        $dt.Rows.Add($r); $i++
    }
    return , $dt
}

function Global:ConvertTo-RogueRowFilter {
    param([int]$MinRank = 1, [string]$Text = '', [string[]]$Columns = @())
    $f = "SevRank >= $MinRank"
    if ($Text.Trim()) {
        $t = ($Text.Trim() -replace "'", "''") -replace '([\[\]\*%])', '[$1]'
        $parts = @($Columns | ForEach-Object { "[$_] LIKE '*$t*'" })
        if ($parts.Count -gt 0) { $f += ' AND (' + ($parts -join ' OR ') + ')' }
    }
    return $f
}

function Global:Format-RogueDetail {
    param($F, [string]$Kind)
    if (-not $F) { return '' }
    $L = New-Object System.Collections.Generic.List[string]
    if ($Kind -eq 'Resource') {
        $t = ''; if ($F.Tags) { $t = '  [' + $F.Tags + ']' }
        $L.Add(('[{0}] {1} (PID {2})  score {3}{4}' -f ([string]$F.Sev).ToUpper(), $F.Name, $F.Id, $F.Score, $t))
    } else {
        $who = [string]$F.Name; if ([string]$F.Id -ne '-') { $who = "$($F.Name) (PID $($F.Id))" }
        $L.Add(('[{0}] ({1}) {2} - {3}' -f ([string]$F.Sev).ToUpper(), $F.Conf, $F.Title, $who))
    }
    if ($F.PSObject.Properties['Start'] -and $F.Start) { $L.Add(('Started : {0}   children: {1}' -f $F.Start.ToString('yyyy-MM-dd HH:mm:ss'), $F.Children)) }
    $L.Add('')
    $L.Add('Why     : ' + $F.Why)
    $L.Add('')
    $L.Add('Evidence:')
    foreach ($e in @($F.Evidence)) { $L.Add('  ' + $e) }
    if ($F.PSObject.Properties['CommandLine'] -and $F.CommandLine) { $L.Add(''); $L.Add('Full command line:'); $L.Add('  ' + $F.CommandLine) }
    $L.Add('')
    $L.Add('Suggested commands (NOT run by this tool - review, copy and decide yourself):')
    foreach ($x in @($F.Fix)) { $L.Add('  ' + $x) }
    return ($L -join "`r`n")
}

function Global:Format-RogueReport {
    param($Result)
    if (-not $Result) { return '' }
    $s = $Result.Summary
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add('AI Rogue Process Detector - report (read-only scan)')
    $L.Add(('Host {0} | scanned {1} | {2:N1} s | elevated {3}' -f $env:COMPUTERNAME, $Result.Time.ToString('yyyy-MM-dd HH:mm:ss'), $s.Seconds, $s.Elevated))
    $L.Add(('RAM {0:N1} GB, {1:N1} GB free | commit {2:N1} of {3:N1} GB' -f $s.RamTotalGB, $s.RamFreeGB, $s.CommitUsedGB, $s.CommitLimitGB))
    if ($s.TopRateMBps -gt 0) { $L.Add(('Fastest grower {0} at {1:N1} MB/s -> commit limit in ~{2:N0} min' -f $s.TopGrow, $s.TopRateMBps, $s.MinutesToLimit)) }
    $L.Add(('Findings: {0} High | {1} Medium | {2} Low' -f $s.High, $s.Medium, $s.Low))
    $L.Add('')
    $L.Add('=== RESOURCE FINDINGS ===')
    foreach ($f in @($Result.Resource)) { $L.Add((Format-RogueDetail -F $f -Kind 'Resource')); $L.Add('') }
    $L.Add('=== SECURITY FINDINGS ===')
    foreach ($f in @($Result.Security)) { $L.Add((Format-RogueDetail -F $f -Kind 'Security')); $L.Add('') }
    $L.Add('=== COVERAGE NOTES ===')
    foreach ($x in @($Result.Limits)) { $L.Add('- ' + $x) }
    $L.Add('')
    $L.Add('Nothing was stopped or changed by this tool.')
    return ($L -join "`r`n")
}

# ================================= GATE 1 (unit tests) ==========================
if ($Script:NoLaunch) { return }

Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue
[System.Windows.Forms.Application]::EnableVisualStyles()

# ================================ GUI HELPERS ====================================
# GUI state lives in one global hashtable so handlers and helpers resolve it at run time.
$Global:RogueGui = @{ Job = $null; Last = $null; Errors = @(); ResView = $null; SecView = $null; ScannerPath = $Script:ScannerPath }

function Global:New-RogueGrid {
    $g = New-Object System.Windows.Forms.DataGridView
    $g.Dock = 'Fill'; $g.ReadOnly = $true; $g.AllowUserToAddRows = $false; $g.AllowUserToDeleteRows = $false
    $g.AllowUserToResizeRows = $false; $g.SelectionMode = 'FullRowSelect'; $g.MultiSelect = $false
    $g.RowHeadersVisible = $false; $g.BorderStyle = 'None'; $g.BackgroundColor = [System.Drawing.SystemColors]::Window
    $g.AutoGenerateColumns = $true; $g.ColumnHeadersHeightSizeMode = 'AutoSize'
    $g.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(51, 102, 170)
    $pi = $g.GetType().GetProperty('DoubleBuffered', [Reflection.BindingFlags]'Instance,NonPublic')
    if ($pi) { $pi.SetValue($g, $true, $null) }
    return $g
}

function Global:Set-RogueGridLayout {
    param($Grid, [string]$Kind)
    foreach ($h in @('Idx', 'SevRank', 'ConfRank')) { if ($Grid.Columns[$h]) { $Grid.Columns[$h].Visible = $false } }
    $w = @{ Severity = 70; Score = 55; Process = 180; PID = 65; Tags = 150; Confidence = 85; Check = 240; Target = 300 }
    foreach ($c in @($Grid.Columns)) {
        if ($w.ContainsKey($c.Name)) { $c.AutoSizeMode = 'None'; $c.Width = $w[$c.Name] }
        if ($c.Name -eq 'Why') { try { $c.MinimumWidth = 200 } catch { }; $c.AutoSizeMode = 'Fill' }
        if ($c.Name -eq 'Severity' -or $c.Name -eq 'Confidence') { $c.SortMode = 'Programmatic' }
    }
}

function Global:Get-RogueSelected {
    # Returns @{ F = finding; Kind = 'Resource'|'Security' } for the selected row of the active tab, or $null.
    $G = $Global:RogueGui
    if (-not $G.Last) { return $null }
    $kind = 'Resource'; $grid = $G.ResGrid
    if ($G.Tabs.SelectedTab -eq $G.TabSec) { $kind = 'Security'; $grid = $G.SecGrid } elseif ($G.Tabs.SelectedTab -ne $G.TabRes) { return $null }
    if ($grid.SelectedRows.Count -eq 0) { return $null }
    $drv = $grid.SelectedRows[0].DataBoundItem
    if (-not $drv) { return $null }
    $idx = [int]$drv.Row['Idx']
    $list = @($G.Last.Resource); if ($kind -eq 'Security') { $list = @($G.Last.Security) }
    if ($idx -ge $list.Count) { return $null }
    return @{ F = $list[$idx]; Kind = $kind }
}

function Global:Update-RogueDetail {
    $G = $Global:RogueGui
    $sel = Get-RogueSelected
    if ($sel) { $G.Detail.Text = Format-RogueDetail -F $sel.F -Kind $sel.Kind } elseif ($G.Tabs.SelectedTab -ne $G.TabNotes) { $G.Detail.Text = '' }
    $isProc = ($sel -and [string]$sel.F.Id -ne '-')
    $G.BtnKill.Enabled = [bool]$isProc; $G.BtnKillTree.Enabled = [bool]$isProc
    $G.BtnFix.Enabled = [bool]$sel
}

function Global:Update-RogueFilter {
    $G = $Global:RogueGui
    $min = 1; if ($G.CmbSev.SelectedIndex -eq 1) { $min = 2 } elseif ($G.CmbSev.SelectedIndex -eq 2) { $min = 3 }
    if ($null -ne $G.ResView) { $G.ResView.RowFilter = ConvertTo-RogueRowFilter -MinRank $min -Text $G.TxtFilter.Text -Columns @('Process', 'Tags', 'Why') }
    if ($null -ne $G.SecView) { $G.SecView.RowFilter = ConvertTo-RogueRowFilter -MinRank $min -Text $G.TxtFilter.Text -Columns @('Check', 'Target', 'Why', 'Confidence') }
    if ($null -ne $G.ResView) { $G.TabRes.Text = ('Resource findings ({0})' -f $G.ResView.Count) }
    if ($null -ne $G.SecView) { $G.TabSec.Text = ('Security findings ({0})' -f $G.SecView.Count) }
    Update-RogueDetail
}

function Global:Set-RogueBusy {
    param([bool]$Busy)
    $G = $Global:RogueGui
    foreach ($c in @($G.BtnScan, $G.BtnWatch, $G.NumSamples, $G.NumInterval, $G.ChkSig, $G.ChkNet, $G.ChkPers, $G.ChkMod)) { $c.Enabled = -not $Busy }
    $G.BtnCancel.Enabled = $Busy
    if ($Busy) { $G.Progress.Style = 'Marquee'; $G.Progress.Visible = $true } else { $G.Progress.Visible = $false }
}

function Global:Start-RogueGuiScan {
    param([bool]$Watch)
    $G = $Global:RogueGui
    if ($G.Job) { return }
    try {
        $ov = Get-RogueScanOverrides -Watch $Watch -Samples ([int]$G.NumSamples.Value) -IntervalSec ([int]$G.NumInterval.Value) -Signatures $G.ChkSig.Checked -Network $G.ChkNet.Checked -Persistence $G.ChkPers.Checked -Modules $G.ChkMod.Checked
        $txt = Get-RogueScannerText -Path $G.ScannerPath -Overrides $ov
        $G.Job = Start-RogueScanJob -ScriptText $txt
        Set-RogueBusy -Busy $true
        $mode = 'one-shot'; if ($Watch) { $mode = ('watch, {0} samples x {1} s' -f $G.NumSamples.Value, $G.NumInterval.Value) }
        $G.LblStatus.Text = "Scanning ($mode)..."
        $G.Timer.Start()
    } catch {
        [System.Windows.Forms.MessageBox]::Show($G.Form, $_.Exception.Message, 'Cannot start scan', 'OK', 'Error') | Out-Null
    }
}

function Global:Stop-RogueGuiScan {
    $G = $Global:RogueGui
    if (-not $G.Job) { return }
    $G.Timer.Stop()
    try { $G.Job.PS.Stop() } catch { }
    try { $G.Job.PS.Dispose(); $G.Job.RS.Close(); $G.Job.RS.Dispose() } catch { }
    $G.Job = $null
    Set-RogueBusy -Busy $false
    $G.LblStatus.Text = 'Scan cancelled.'
}

function Global:Invoke-RogueTimerTick {
    $G = $Global:RogueGui
    $j = $G.Job
    if (-not $j) { $G.Timer.Stop(); return }
    $info = $j.PS.Streams.Information
    if ($info.Count -gt $j.InfoSeen) {
        for ($k = $info.Count - 1; $k -ge $j.InfoSeen; $k--) { $m = [string]$info[$k].MessageData; if ($m -match '^\[\d/\d\]') { $G.LblStep = $m.Trim(); break } }
        $j.InfoSeen = $info.Count
    }
    $G.LblStatus.Text = ('{0}   ({1:N0} s)' -f $G.LblStep, ((Get-Date) - $j.Started).TotalSeconds)
    if ($j.Handle.IsCompleted) {
        $G.Timer.Stop()
        $done = Complete-RogueScanJob -Job $j
        $G.Job = $null
        Set-RogueBusy -Busy $false
        $G.Errors = $done.Errors
        if ($done.Result) { Show-RogueResult -Result $done.Result } else { $G.LblStatus.Text = 'Scan failed - see Coverage notes.'; $G.Notes.Text = ($done.Errors -join "`r`n"); $G.Tabs.SelectedTab = $G.TabNotes }
    }
}

function Global:Show-RogueResult {
    param($Result)
    $G = $Global:RogueGui
    $G.Last = $Result
    $s = $Result.Summary
    $G.ResView = New-Object System.Data.DataView((ConvertTo-RogueTable -Findings $Result.Resource -Kind 'Resource'))
    $G.ResView.Sort = 'SevRank DESC, Score DESC'
    $G.SecView = New-Object System.Data.DataView((ConvertTo-RogueTable -Findings $Result.Security -Kind 'Security'))
    $G.SecView.Sort = 'SevRank DESC, ConfRank DESC'
    $G.ResGrid.DataSource = $G.ResView
    $G.SecGrid.DataSource = $G.SecView
    Set-RogueGridLayout -Grid $G.ResGrid -Kind 'Resource'
    Set-RogueGridLayout -Grid $G.SecGrid -Kind 'Security'
    $notes = @($Result.Limits) + @($G.Errors)
    $G.Notes.Text = (@($notes | ForEach-Object { '- ' + $_ }) -join "`r`n")
    $G.TabNotes.Text = ('Coverage notes ({0})' -f $notes.Count)
    Update-RogueFilter
    $la = $s.LookAt
    if ($la) {
        $who = [string]$la.Name; if ([string]$la.Id -ne '-') { $who = "$($la.Name) PID $($la.Id)" }
        $G.LookAt.Text = ('  LOOK AT:  [{0}] {1} - {2}' -f ([string]$la.Sev).ToUpper(), $who, $la.Why)
        $col = [System.Drawing.Color]::FromArgb(220, 235, 255); if ($la.Sev -eq 'High') { $col = [System.Drawing.Color]::FromArgb(255, 205, 205) } elseif ($la.Sev -eq 'Medium') { $col = [System.Drawing.Color]::FromArgb(255, 240, 190) }
        $G.LookAt.BackColor = $col
    } else { $G.LookAt.Text = '  LOOK AT:  nothing - the system looks clean by these checks.'; $G.LookAt.BackColor = [System.Drawing.Color]::FromArgb(210, 240, 210) }
    $mem = ''
    if ($s.RamTotalGB -gt 0) { $mem = ('RAM {0:N1} GB, {1:N1} free ({2:N0}% used) | commit {3:N1}/{4:N1} GB' -f $s.RamTotalGB, $s.RamFreeGB, (100 * ($s.RamTotalGB - $s.RamFreeGB) / $s.RamTotalGB), $s.CommitUsedGB, $s.CommitLimitGB) }
    if ($s.TopRateMBps -gt 0) { $mem += (' | GROWING: {0} {1:N1} MB/s -> limit in ~{2:N0} min' -f $s.TopGrow, $s.TopRateMBps, $s.MinutesToLimit) }
    $G.LblMem.Text = $mem
    $G.LblCounts.Text = ('{0} High | {1} Medium | {2} Low' -f $s.High, $s.Medium, $s.Low)
    $watch = 'one-shot'; if ($s.WatchSamples -gt 1) { $watch = ('watch {0} samples / {1:N0} s, {2} started, {3} exited' -f $s.WatchSamples, $s.WatchSeconds, $s.Started, $s.Exited) }
    $G.LblStatus.Text = ('Scanned {0} processes at {1} in {2:N1} s ({3}). Nothing was changed.' -f $s.Scanned, $Result.Time.ToString('HH:mm:ss'), $s.Seconds, $watch)
    $G.Form.Text = ('AI Rogue Process Detector (read-only) - last scan {0}' -f $Result.Time.ToString('HH:mm:ss'))
}

function Global:Invoke-RogueCopyKill {
    param([bool]$Tree)
    $G = $Global:RogueGui
    $sel = Get-RogueSelected
    if (-not $sel -or [string]$sel.F.Id -eq '-') { return }
    $f = $sel.F; $id = [int]$f.Id; $name = [string]$f.Name
    $why = Test-RogueProtectedProcess -Name $name -Id $id -SelfIds (Get-RogueSelfIds)
    if ($why) { [System.Windows.Forms.MessageBox]::Show($G.Form, "No stop command copied.`r`n`r`n$why", 'Refused', 'OK', 'Warning') | Out-Null; return }
    if (-not $f.Start) { [System.Windows.Forms.MessageBox]::Show($G.Form, "The start time of PID $id is unknown, so a guarded command cannot be built (it could hit a reused PID). Nothing copied.", 'Cannot guard', 'OK', 'Warning') | Out-Null; return }
    $live = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$id" -ErrorAction SilentlyContinue
    if (-not $live) { [System.Windows.Forms.MessageBox]::Show($G.Form, "PID $id ($name) has already exited. Nothing to copy - re-scan to refresh.", 'Already gone', 'OK', 'Information') | Out-Null; return }
    if (-not $live.CreationDate -or [math]::Abs(($live.CreationDate - $f.Start).TotalSeconds) -gt 1) { [System.Windows.Forms.MessageBox]::Show($G.Form, "PID $id now belongs to a DIFFERENT process ($($live.Name), started $($live.CreationDate)). Nothing copied - re-scan.", 'PID reused', 'OK', 'Warning') | Out-Null; return }
    $cmd = New-RogueKillCommand -Id $id -Name $name -Start $f.Start -Tree $Tree
    $kids = [int]@(Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId=$id" -ErrorAction SilentlyContinue).Count
    $cl = [string]$live.CommandLine; if ($cl.Length -gt 300) { $cl = $cl.Substring(0, 300) + '...' }
    $scope = 'this process only'; if ($Tree) { $scope = "this process AND its $kids child process(es) (taskkill /T)" }
    $msg = "Copy a STOP command to the clipboard?`r`n`r`n" +
           ("  {0}  PID {1}   [{2}]`r`n" -f $name, $id, ([string]$f.Sev).ToUpper()) +
           ("  Started : {0}`r`n" -f $live.CreationDate.ToString('yyyy-MM-dd HH:mm:ss')) +
           ("  Memory  : WS {0:N2} GB, commit {1:N2} GB (live)`r`n" -f ($live.WorkingSetSize / 1GB), ($live.PageFileUsage / 1MB)) +
           ("  Scope   : {0}`r`n" -f $scope) +
           ("  Cmdline : {0}`r`n`r`n" -f $cl) +
           (Get-RogueCaution -Name $name) + "`r`n`r`n" +
           "This tool will NOT run it. You paste and run it yourself. The command re-checks the process name and start time, and refuses if the PID was reused.`r`n`r`nCommand:`r`n" + $cmd
    $ans = [System.Windows.Forms.MessageBox]::Show($G.Form, $msg, 'Guarded stop command - confirm copy', 'YesNo', 'Warning', 'Button2')
    if ($ans -eq 'Yes') {
        [System.Windows.Forms.Clipboard]::SetText($cmd)
        $G.LblStatus.Text = ('Copied guarded stop command for {0} PID {1}. Paste it into PowerShell to run it yourself - nothing was run.' -f $name, $id)
    } else { $G.LblStatus.Text = 'Stop command not copied.' }
}

function Global:Invoke-RogueCopyText {
    param([string]$What)
    $G = $Global:RogueGui
    $t = ''
    $sel = Get-RogueSelected
    if ($What -eq 'Fix' -and $sel) { $t = "# Suggested by AI Rogue Process Detector for $($sel.F.Name) - review before running anything`r`n" + (@($sel.F.Fix) -join "`r`n") }
    elseif ($What -eq 'Detail' -and $sel) { $t = Format-RogueDetail -F $sel.F -Kind $sel.Kind }
    elseif ($What -eq 'Pid' -and $sel -and [string]$sel.F.Id -ne '-') { $t = [string]$sel.F.Id }
    elseif ($What -eq 'Report' -and $G.Last) { $t = Format-RogueReport -Result $G.Last }
    if ($t) { [System.Windows.Forms.Clipboard]::SetText($t); $G.LblStatus.Text = "Copied $What to the clipboard." }
}

function Global:Save-RogueReport {
    $G = $Global:RogueGui
    if (-not $G.Last) { return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'Text file (*.txt)|*.txt'; $dlg.FileName = ('RogueScan-{0}.txt' -f $G.Last.Time.ToString('yyyyMMdd-HHmm'))
    $dlg.InitialDirectory = [Environment]::GetFolderPath('MyDocuments')
    if ($dlg.ShowDialog($G.Form) -eq 'OK') {
        [IO.File]::WriteAllText($dlg.FileName, (Format-RogueReport -Result $G.Last), [Text.Encoding]::UTF8)
        $G.LblStatus.Text = 'Report saved to: ' + $dlg.FileName
    }
    $dlg.Dispose()
}

# ================================= FORM ==========================================
$G = $Global:RogueGui
$form = New-Object System.Windows.Forms.Form
$form.Text = 'AI Rogue Process Detector (read-only)'
$form.Size = New-Object System.Drawing.Size(1400, 880)
$form.MinimumSize = New-Object System.Drawing.Size(900, 560)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$form.KeyPreview = $true
$G.Form = $form

# toolbar
$bar = New-Object System.Windows.Forms.FlowLayoutPanel
$bar.Dock = 'Top'; $bar.AutoSize = $true; $bar.AutoSizeMode = 'GrowAndShrink'; $bar.WrapContents = $true; $bar.Padding = New-Object System.Windows.Forms.Padding(6, 6, 6, 2)
$mkBtn = { param($t, $w) $b = New-Object System.Windows.Forms.Button; $b.Text = $t; $b.Width = $w; $b.Height = 28; $b }
$mkLbl = { param($t) $l = New-Object System.Windows.Forms.Label; $l.Text = $t; $l.AutoSize = $true; $l.Margin = New-Object System.Windows.Forms.Padding(8, 8, 2, 0); $l }
$mkChk = { param($t) $c = New-Object System.Windows.Forms.CheckBox; $c.Text = $t; $c.Checked = $true; $c.AutoSize = $true; $c.Margin = New-Object System.Windows.Forms.Padding(4, 7, 2, 0); $c }

$G.BtnScan  = & $mkBtn 'Scan (F5)' 90
$G.BtnWatch = & $mkBtn 'Watch scan (F6)' 120
$G.NumSamples = New-Object System.Windows.Forms.NumericUpDown; $G.NumSamples.Minimum = 2; $G.NumSamples.Maximum = 20; $G.NumSamples.Value = 2; $G.NumSamples.Width = 45; $G.NumSamples.Margin = New-Object System.Windows.Forms.Padding(2, 5, 2, 0)
$G.NumInterval = New-Object System.Windows.Forms.NumericUpDown; $G.NumInterval.Minimum = 1; $G.NumInterval.Maximum = 120; $G.NumInterval.Value = 5; $G.NumInterval.Width = 50; $G.NumInterval.Margin = New-Object System.Windows.Forms.Padding(2, 5, 2, 0)
$G.ChkSig  = & $mkChk 'Signatures'
$G.ChkNet  = & $mkChk 'Network'
$G.ChkPers = & $mkChk 'Persistence'
$G.ChkMod  = & $mkChk 'Modules'
$G.BtnCancel = & $mkBtn 'Cancel' 70; $G.BtnCancel.Enabled = $false
$G.CmbSev = New-Object System.Windows.Forms.ComboBox; $G.CmbSev.DropDownStyle = 'DropDownList'; [void]$G.CmbSev.Items.AddRange(@('Low+', 'Medium+', 'High only')); $G.CmbSev.SelectedIndex = 0; $G.CmbSev.Width = 85; $G.CmbSev.Margin = New-Object System.Windows.Forms.Padding(2, 5, 2, 0)
$G.TxtFilter = New-Object System.Windows.Forms.TextBox; $G.TxtFilter.Width = 150; $G.TxtFilter.Margin = New-Object System.Windows.Forms.Padding(2, 5, 2, 0)
$G.BtnKill     = & $mkBtn 'Copy stop command...' 150; $G.BtnKill.Enabled = $false
$G.BtnKillTree = & $mkBtn 'Copy stop tree...' 125; $G.BtnKillTree.Enabled = $false
$G.BtnFix      = & $mkBtn 'Copy suggested cmds' 140; $G.BtnFix.Enabled = $false
$G.BtnReport   = & $mkBtn 'Copy report' 95
$G.BtnSave     = & $mkBtn 'Save report...' 105
$G.BtnKill.BackColor = [System.Drawing.Color]::FromArgb(255, 228, 225)
$G.BtnKillTree.BackColor = [System.Drawing.Color]::FromArgb(255, 228, 225)
$tips = New-Object System.Windows.Forms.ToolTip
$tips.SetToolTip($G.BtnScan, 'Instant one-shot scan (lifetime averages).')
$tips.SetToolTip($G.BtnWatch, 'Sample the process table N times, S seconds apart, to catch memory/handle growth, CPU right now and spawn churn.')
$tips.SetToolTip($G.BtnKill, 'Copies (never runs) a guarded Stop-Process command after a confirmation. It re-checks the PID start time.')
$tips.SetToolTip($G.BtnKillTree, 'Same, but taskkill /T also ends the child processes.')
$tips.SetToolTip($G.ChkSig, 'Authenticode check of running images (slowest step).')
foreach ($c in @($G.BtnScan, $G.BtnWatch, (& $mkLbl 'samples'), $G.NumSamples, (& $mkLbl 'every'), $G.NumInterval, (& $mkLbl 's'), $G.ChkSig, $G.ChkNet, $G.ChkPers, $G.ChkMod, $G.BtnCancel, (& $mkLbl '|  Show'), $G.CmbSev, (& $mkLbl 'Filter'), $G.TxtFilter, (& $mkLbl '|'), $G.BtnKill, $G.BtnKillTree, $G.BtnFix, $G.BtnReport, $G.BtnSave)) { $bar.Controls.Add($c) }

# look-at banner
$G.LookAt = New-Object System.Windows.Forms.Label
$G.LookAt.Dock = 'Top'; $G.LookAt.Height = 30; $G.LookAt.TextAlign = 'MiddleLeft'; $G.LookAt.AutoEllipsis = $true
$G.LookAt.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
$G.LookAt.Text = '  Starting the first scan...'

# tabs + grids + detail
$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = 'Fill'; $split.Orientation = 'Horizontal'; $split.SplitterWidth = 6
$G.Tabs = New-Object System.Windows.Forms.TabControl; $G.Tabs.Dock = 'Fill'
$G.TabRes = New-Object System.Windows.Forms.TabPage; $G.TabRes.Text = 'Resource findings'
$G.TabSec = New-Object System.Windows.Forms.TabPage; $G.TabSec.Text = 'Security findings'
$G.TabNotes = New-Object System.Windows.Forms.TabPage; $G.TabNotes.Text = 'Coverage notes'
$G.ResGrid = New-RogueGrid; $G.SecGrid = New-RogueGrid
$G.TabRes.Controls.Add($G.ResGrid); $G.TabSec.Controls.Add($G.SecGrid)
$G.Notes = New-Object System.Windows.Forms.TextBox; $G.Notes.Multiline = $true; $G.Notes.ReadOnly = $true; $G.Notes.ScrollBars = 'Both'; $G.Notes.WordWrap = $true; $G.Notes.Dock = 'Fill'; $G.Notes.Font = New-Object System.Drawing.Font('Consolas', 9)
$G.TabNotes.Controls.Add($G.Notes)
$G.Tabs.TabPages.AddRange(@($G.TabRes, $G.TabSec, $G.TabNotes))
$G.Detail = New-Object System.Windows.Forms.TextBox; $G.Detail.Multiline = $true; $G.Detail.ReadOnly = $true; $G.Detail.ScrollBars = 'Both'; $G.Detail.WordWrap = $false; $G.Detail.Dock = 'Fill'; $G.Detail.Font = New-Object System.Drawing.Font('Consolas', 9); $G.Detail.BackColor = [System.Drawing.Color]::FromArgb(250, 250, 250)
$split.Panel1.Controls.Add($G.Tabs)
$split.Panel2.Controls.Add($G.Detail)

# context menu (same guarded actions)
$ctx = New-Object System.Windows.Forms.ContextMenuStrip
$miKill = $ctx.Items.Add('Copy guarded stop command...'); $miKill.Add_Click({ Invoke-RogueCopyKill -Tree $false })
$miTree = $ctx.Items.Add('Copy guarded stop of process tree...'); $miTree.Add_Click({ Invoke-RogueCopyKill -Tree $true })
[void]$ctx.Items.Add('-')
$miFix = $ctx.Items.Add('Copy suggested commands'); $miFix.Add_Click({ Invoke-RogueCopyText -What 'Fix' })
$miDet = $ctx.Items.Add('Copy details'); $miDet.Add_Click({ Invoke-RogueCopyText -What 'Detail' })
$miPid = $ctx.Items.Add('Copy PID'); $miPid.Add_Click({ Invoke-RogueCopyText -What 'Pid' })
$ctx.Add_Opening({ $s = Get-RogueSelected; $p = ($s -and [string]$s.F.Id -ne '-'); $miKill.Enabled = [bool]$p; $miTree.Enabled = [bool]$p; $miPid.Enabled = [bool]$p; $miFix.Enabled = [bool]$s; $miDet.Enabled = [bool]$s })
$G.ResGrid.ContextMenuStrip = $ctx; $G.SecGrid.ContextMenuStrip = $ctx

# status strip
$status = New-Object System.Windows.Forms.StatusStrip
$G.LblStatus = New-Object System.Windows.Forms.ToolStripStatusLabel; $G.LblStatus.Spring = $true; $G.LblStatus.TextAlign = 'MiddleLeft'; $G.LblStatus.Text = 'Ready.'
$G.Progress = New-Object System.Windows.Forms.ToolStripProgressBar; $G.Progress.Visible = $false; $G.Progress.Width = 120
$G.LblMem = New-Object System.Windows.Forms.ToolStripStatusLabel
$G.LblCounts = New-Object System.Windows.Forms.ToolStripStatusLabel
$G.LblStep = 'Starting...'
[void]$status.Items.AddRange(@($G.LblStatus, $G.Progress, $G.LblMem, $G.LblCounts))

# dock order: Fill first, then the Top bars (last added docks outermost), then the status strip
$form.Controls.Add($split)
$form.Controls.Add($G.LookAt)
$form.Controls.Add($bar)
$form.Controls.Add($status)

$G.Timer = New-Object System.Windows.Forms.Timer; $G.Timer.Interval = 300

# --- handlers (thin: delegate to the helpers above) ---
$G.BtnScan.Add_Click({ Start-RogueGuiScan -Watch $false })
$G.BtnWatch.Add_Click({ Start-RogueGuiScan -Watch $true })
$G.BtnCancel.Add_Click({ Stop-RogueGuiScan })
$G.BtnKill.Add_Click({ Invoke-RogueCopyKill -Tree $false })
$G.BtnKillTree.Add_Click({ Invoke-RogueCopyKill -Tree $true })
$G.BtnFix.Add_Click({ Invoke-RogueCopyText -What 'Fix' })
$G.BtnReport.Add_Click({ Invoke-RogueCopyText -What 'Report' })
$G.BtnSave.Add_Click({ Save-RogueReport })
$G.Timer.Add_Tick({ Invoke-RogueTimerTick })
$G.CmbSev.Add_SelectedIndexChanged({ Update-RogueFilter })
$G.TxtFilter.Add_TextChanged({ Update-RogueFilter })
$G.Tabs.Add_SelectedIndexChanged({ Update-RogueDetail })
foreach ($gr in @($G.ResGrid, $G.SecGrid)) {
    $gr.Add_SelectionChanged({ Update-RogueDetail })
    $gr.Add_CellMouseDown({ param($s, $e) if ($e.Button -eq 'Right' -and $e.RowIndex -ge 0) { $s.ClearSelection(); $s.Rows[$e.RowIndex].Selected = $true; $s.CurrentCell = $s.Rows[$e.RowIndex].Cells[$s.FirstDisplayedScrollingColumnIndex] } })
    $gr.Add_CellFormatting({
        param($s, $e)
        if ($e.RowIndex -lt 0) { return }
        $drv = $s.Rows[$e.RowIndex].DataBoundItem
        if (-not $drv) { return }
        $r = [int]$drv.Row['SevRank']
        if ($r -eq 3) { $e.CellStyle.BackColor = [System.Drawing.Color]::FromArgb(255, 215, 215) } elseif ($r -eq 2) { $e.CellStyle.BackColor = [System.Drawing.Color]::FromArgb(255, 244, 205) } else { $e.CellStyle.BackColor = [System.Drawing.Color]::FromArgb(232, 242, 255) }
    })
    $gr.Add_ColumnHeaderMouseClick({
        param($s, $e)
        $col = $s.Columns[$e.ColumnIndex]
        if ($col.SortMode -ne 'Programmatic') { return }
        $dv = $s.DataSource
        if ($null -eq $dv) { return }
        $key = 'SevRank'; if ($col.Name -eq 'Confidence') { $key = 'ConfRank' }
        $desc = ($col.HeaderCell.SortGlyphDirection -ne 'Descending')
        $dir = 'ASC'; if ($desc) { $dir = 'DESC' }
        $tie = 'Score'; if ($s.Columns['Score'] -eq $null) { $tie = 'ConfRank'; if ($key -eq 'ConfRank') { $tie = 'SevRank' } }
        $dv.Sort = "$key $dir, $tie DESC"
        foreach ($c in @($s.Columns)) { $c.HeaderCell.SortGlyphDirection = 'None' }
        if ($desc) { $col.HeaderCell.SortGlyphDirection = 'Descending' } else { $col.HeaderCell.SortGlyphDirection = 'Ascending' }
    })
    $gr.Add_DataBindingComplete({ param($s, $e) foreach ($h in @('Idx', 'SevRank', 'ConfRank')) { if ($s.Columns[$h]) { $s.Columns[$h].Visible = $false } } })
}
$form.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq 'F5') { Start-RogueGuiScan -Watch $false } elseif ($e.KeyCode -eq 'F6') { Start-RogueGuiScan -Watch $true } })
$form.Add_Shown({ $fm = $Global:RogueGui.Form; $fm.WindowState = 'Minimized'; $fm.WindowState = 'Normal'; $fm.Activate();   # a hidden-window launch applies SW_HIDE to the first window; an explicit restore overrides it
    $split.SplitterDistance = [int]($split.Height * 0.55); Start-RogueGuiScan -Watch $true })
$form.Add_FormClosing({ $j = $Global:RogueGui.Job; if ($j) { try { $j.PS.Stop(); $j.PS.Dispose(); $j.RS.Close(); $j.RS.Dispose() } catch { } }; $Global:RogueGui.Timer.Stop() })

# ================================ GATE 2 (headless smoke) =======================
if ($Script:NoShow) { $form.Dispose(); return }

[void]$form.ShowDialog()
$G.Timer.Dispose()
$form.Dispose()
$Global:RogueGui = $null
