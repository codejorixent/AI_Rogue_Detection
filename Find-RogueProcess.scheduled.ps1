#Requires -Version 5.1
<#
  Find-RogueProcess.scheduled.ps1  -  unattended runner for the AI Rogue Process Detector (CLI only)
  Author  : RichardEspiritu
  Version : 1.1 (2026-12-13)

  Runs Find-RogueProcess.ps1 (same folder) and raises a Windows toast ONLY when something needs you.
  Read-only: it never stops or changes anything. Runs at below-normal priority.

  -Mode Pulse (every 10 min)  three stages, each only if the previous one found something:
     1. GATE     one lightweight process snapshot (~0.1 s). Exits at once if no process is near any
                 threshold, no shell/runtime is orphaned, and RAM/commit are healthy. Most runs end here.
     2. PULSE    resource-only watch scan, 3 samples x 10 s (growth, leaks, CPU now, orphans, AI leftovers).
     3. CONFIRM  if PULSE produced a candidate alert: a second resource-only scan, 4 samples x 15 s.
                 Only findings present in BOTH scans alert, so a short memory burst never alerts.
  -Mode Deep (daily + at logon)  full scan (signatures, network, persistence, modules), then CONFIRM
                 for any resource candidate. Security alerts need Medium/High AND confirmed/suspicious.

  Alerts (toast) on: Medium/High resource findings, commit limit projected within $AlertMinutes,
  RAM >= $AlertRamPct %, commit >= $AlertCommitPct %. Low findings never alert. A repeat of an alert
  still sitting in Action Center is refreshed silently; a new or escalated finding pops up.

  Footprint: no files unless $LogPath is set. Exit codes when run directly: 0 nothing to report,
  10 Medium alert, 20 High alert, 1 error (conhost --headless does not pass them to Task Scheduler).

  Manual use:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess.scheduled.ps1 -Mode Pulse -ShowResult
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess.scheduled.ps1 -TestToast
#>
param(
    [ValidateSet('Pulse', 'Deep')][string]$Mode = 'Pulse',
    [switch]$TestToast,
    [switch]$ShowResult,
    [switch]$NoToast,
    [switch]$SkipGate
)

# ------------------------------- Config -----------------------------------
$ScannerPath     = Join-Path $PSScriptRoot 'Find-RogueProcess.ps1'
$GuiName         = 'Find-RogueProcess-GUI.ps1'
$LogPath         = ''      # '' = no log. e.g. "$env:LOCALAPPDATA\AIRogueDetector\alerts.log" (one line per run)
$PulseSamples    = 3; $PulseInterval   = 10   # 20 s window
$ConfirmSamples  = 4; $ConfirmInterval = 15   # 45 s window, only when a candidate exists
$DeepSamples     = 3; $DeepInterval    = 10
$GateWsGB        = 1.5     # gate trips below the scanner's own warn levels (2 GB WS / 4 GB commit / 10k / 500)
$GateCommitGB    = 3
$GateHandles     = 8000
$GateThreads     = 400
$GateAvgCorePct  = 40      # lifetime average % of one core, runtime >= 30 min
$GateRamPct      = 85
$GateCommitPct   = 80
$AlertMinutes    = 60
$AlertRamPct     = 92
$AlertCommitPct  = 90
$MaxToasts       = 3
$AppId           = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'

$ErrorActionPreference = 'Stop'
$exitCode = 0
$stage = 'start'
$sw = [Diagnostics.Stopwatch]::StartNew()
try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal' } catch { }

# ------------------------------- Toast helper -----------------------------
# WinRT is loaded lazily on the first alert, so quiet runs never pay for it.
$toast = @{ Init = $false; Ok = $false; History = @() }
$sendToast = {
    param([string]$Tag, [string]$Title, [string]$Line1, [string]$Line2)
    if ($NoToast) { return }
    if (-not $toast.Init) {
        $toast.Init = $true
        try {
            [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
            [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
            $toast.Ok = $true
            try { $toast.History = @([Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory($AppId) | ForEach-Object { $_.Tag }) } catch { }
        } catch { }
    }
    if (-not $toast.Ok) { return }
    $history = $toast.History
    $x = '<toast><visual><binding template="ToastGeneric"><text>' + [Security.SecurityElement]::Escape($Title) + '</text><text>' + [Security.SecurityElement]::Escape($Line1) + '</text><text>' + [Security.SecurityElement]::Escape($Line2) + '</text></binding></visual></toast>'
    $doc = New-Object Windows.Data.Xml.Dom.XmlDocument
    $doc.LoadXml($x)
    $t = New-Object Windows.UI.Notifications.ToastNotification($doc)
    $t.Tag = $Tag; $t.Group = 'AIRogue'
    if ($history -contains $Tag) { $t.SuppressPopup = $true }
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($AppId).Show($t)
}
if ($TestToast) {
    try { & $sendToast 'test' 'AI Rogue Process Detector' 'Test notification - alerts will look like this.' ('Review findings with ' + $GuiName) } catch { Write-Output ('Toast failed: ' + $_.Exception.Message) }
    exit 0
}

# ------------------------------- Single instance --------------------------
$mutex = New-Object System.Threading.Mutex($false, 'Local\AIRogueDetectorScheduled')
$owned = $false
try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
if (-not $owned) { exit 0 }

$alerts = New-Object System.Collections.Generic.List[object]
$gateWhy = ''
$res = $null
try {
    $scannerText = [IO.File]::ReadAllText($ScannerPath)

    # ---- scanner runner: rewrites setting lines in memory (the scanner file is never modified)
    $runScan = {
        param([bool]$Full, [int]$Samples, [int]$Interval)
        $ov = [ordered]@{ ReportPath = "''"; EmitResults = '$true'; MinSeverity = "'Low'"; WatchMode = '$true'; WatchSamples = [string]$Samples; WatchIntervalSec = [string]$Interval }
        foreach ($c in 'CheckSignatures', 'CheckNetwork', 'CheckPersistence', 'CheckModules') { $ov[$c] = $(if ($Full) { '$true' } else { '$false' }) }
        $txt = $scannerText
        foreach ($k in $ov.Keys) {
            $rx = '(?m)^(\$' + [regex]::Escape($k) + '\s*=\s*)(''[^'']*''|\S+)'
            if (([regex]::Matches($txt, $rx)).Count -ne 1) { throw "Scanner setting `$$k not found exactly once - scanner version mismatch." }
            $lit = $ov[$k]
            $txt = [regex]::Replace($txt, $rx, { param($m) $m.Groups[1].Value + $lit }.GetNewClosure())
        }
        $r = $null
        foreach ($o in @(& ([scriptblock]::Create($txt)) 6>$null)) { if ($o -and $o.PSObject.Properties['Resource'] -and $o.PSObject.Properties['Summary']) { $r = $o } }
        if (-not $r) { throw 'Scanner returned no result object.' }
        return $r
    }

    # ---- alert candidates from a result: key -> object (key is stable across scans)
    $getCandidates = {
        param($R, [bool]$WithSecurity)
        $c = [ordered]@{}
        $s = $R.Summary
        $memLine = ''
        if ($s.RamTotalGB -gt 0) { $memLine = ('RAM {0:N0}% used | commit {1:N0}%' -f (100 * ($s.RamTotalGB - $s.RamFreeGB) / $s.RamTotalGB), (100 * $s.CommitUsedGB / [math]::Max($s.CommitLimitGB, 1))) }
        if ($s.MinutesToLimit -gt 0) { $memLine += (' | limit in ~{0:N0} min' -f $s.MinutesToLimit) }
        foreach ($f in @($R.Resource)) {
            if ($f.Sev -ne 'High' -and $f.Sev -ne 'Medium') { continue }
            $st = ''; if ($f.PSObject.Properties['Start'] -and $f.Start) { $st = $f.Start.Ticks }
            $tg = 'resource'; if ($f.Tags) { $tg = $f.Tags }
            $c[('r|' + $f.Id + '|' + $st)] = [pscustomobject]@{ Rank = $(if ($f.Sev -eq 'High') { 3 } else { 2 }); Tag = ('r{0}{1}' -f $f.Id, $f.Sev.Substring(0, 1)); Title = ('{0}: {1} PID {2} ({3})' -f $f.Sev.ToUpper(), $f.Name, $f.Id, $tg); L1 = $f.Why; L2 = $memLine; Confirm = $true }
        }
        if ($WithSecurity) {
            foreach ($f in @($R.Security)) {
                if (($f.Sev -ne 'High' -and $f.Sev -ne 'Medium') -or $f.Conf -eq 'heuristic') { continue }
                $who = [string]$f.Name; if ([string]$f.Id -ne '-') { $who = "$($f.Name) PID $($f.Id)" }
                $h = ('{0:x8}' -f ([string]($f.Title + '|' + $f.Name)).GetHashCode())
                $c[('s|' + $h)] = [pscustomobject]@{ Rank = $(if ($f.Sev -eq 'High') { 3 } else { 2 }); Tag = ('s' + $h + $f.Sev.Substring(0, 1)); Title = ('{0} ({1}): {2}' -f $f.Sev.ToUpper(), $f.Conf, $f.Title); L1 = $who; L2 = $f.Why; Confirm = $false }
            }
        }
        if ($s.MinutesToLimit -gt 0 -and $s.MinutesToLimit -lt $AlertMinutes) {
            $c['memgrow'] = [pscustomobject]@{ Rank = 3; Tag = 'memgrow'; Title = ('HIGH: memory runs out in ~{0:N0} min' -f $s.MinutesToLimit); L1 = ('{0} is growing {1:N1} MB/s' -f $s.TopGrow, $s.TopRateMBps); L2 = $memLine; Confirm = $true }
        }
        if ($s.RamTotalGB -gt 0) {
            $ramPct = 100 * ($s.RamTotalGB - $s.RamFreeGB) / $s.RamTotalGB
            $comPct = 100 * $s.CommitUsedGB / [math]::Max($s.CommitLimitGB, 1)
            if ($ramPct -ge $AlertRamPct) { $c['memram'] = [pscustomobject]@{ Rank = 2; Tag = 'memram'; Title = ('MEDIUM: RAM {0:N0}% used' -f $ramPct); L1 = ('{0:N1} GB free of {1:N1} GB' -f $s.RamFreeGB, $s.RamTotalGB); L2 = $memLine; Confirm = $true } }
            if ($comPct -ge $AlertCommitPct) { $c['memcom'] = [pscustomobject]@{ Rank = 3; Tag = 'memcom'; Title = ('HIGH: commit {0:N0}% of limit' -f $comPct); L1 = ('{0:N1} of {1:N1} GB committed' -f $s.CommitUsedGB, $s.CommitLimitGB); L2 = 'New allocations start failing at 100%.'; Confirm = $true } }
        }
        return $c
    }

    # ---- 1. GATE (Pulse only): one slim snapshot, lists read from the scanner file itself
    if ($Mode -eq 'Pulse' -and -not $SkipGate) {
        $stage = 'gate'
        $lists = @{}
        foreach ($name in 'Allowlist', 'ScriptHosts', 'Runtimes', 'TreeRoots') {
            $m = [regex]::Match($scannerText, '(?m)^\$' + $name + '\s*=\s*(@\([^\r\n]*\))')
            if (-not $m.Success) { throw "Scanner list `$$name not found - scanner version mismatch." }
            $set = @{}; foreach ($v in @(& ([scriptblock]::Create($m.Groups[1].Value)))) { $set[([string]$v).ToLower()] = $true }
            $lists[$name] = $set
        }
        $props = 'ProcessId', 'ParentProcessId', 'Name', 'CreationDate', 'WorkingSetSize', 'PageFileUsage', 'HandleCount', 'ThreadCount', 'KernelModeTime', 'UserModeTime'
        $snap = @(Get-CimInstance -ClassName Win32_Process -Property $props)
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property TotalVisibleMemorySize, FreePhysicalMemory, TotalVirtualMemorySize, FreeVirtualMemory
        $now = Get-Date
        $byId = @{}; foreach ($p in $snap) { $byId[[int]$p.ProcessId] = $p }
        $why = New-Object System.Collections.Generic.List[string]
        $ramPct = 100 * ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / [math]::Max($os.TotalVisibleMemorySize, 1)
        $comPct = 100 * ($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / [math]::Max($os.TotalVirtualMemorySize, 1)
        if ($ramPct -ge $GateRamPct) { $why.Add(('RAM {0:N0}%' -f $ramPct)) }
        if ($comPct -ge $GateCommitPct) { $why.Add(('commit {0:N0}%' -f $comPct)) }
        foreach ($p in $snap) {
            $id = [int]$p.ProcessId; if ($id -le 4 -or $id -eq $PID) { continue }
            $b = ([string]$p.Name -replace '\.exe$', '').ToLower()
            $f = 1; if ($lists.Allowlist.ContainsKey($b)) { $f = 4 }
            if ([double]$p.WorkingSetSize -ge $GateWsGB * $f * 1GB) { $why.Add("$($p.Name) $id WS"); continue }
            if ([double]$p.PageFileUsage * 1KB -ge $GateCommitGB * $f * 1GB) { $why.Add("$($p.Name) $id commit"); continue }
            if ([int]$p.HandleCount -ge $GateHandles * $f) { $why.Add("$($p.Name) $id handles"); continue }
            if ([int]$p.ThreadCount -ge $GateThreads * $f) { $why.Add("$($p.Name) $id threads"); continue }
            if ($p.CreationDate -and $f -eq 1) {
                $run = ($now - $p.CreationDate).TotalSeconds
                if ($run -ge 1800 -and (([double]$p.KernelModeTime + [double]$p.UserModeTime) / 1e7 / $run * 100) -ge $GateAvgCorePct) { $why.Add("$($p.Name) $id cpu"); continue }
            }
            if ($f -eq 1 -and ($lists.ScriptHosts.ContainsKey($b) -or $lists.Runtimes.ContainsKey($b))) {
                $cur = $p; $d = 0
                while ($cur -and $d -lt 10) {
                    $cb = ([string]$cur.Name -replace '\.exe$', '').ToLower()
                    if ($d -gt 0 -and $lists.TreeRoots.ContainsKey($cb)) { break }
                    $pp = [int]$cur.ParentProcessId
                    if ($pp -le 4) { break }
                    $par = $byId[$pp]
                    if (-not $par -or ($par.CreationDate -and $cur.CreationDate -and $par.CreationDate -gt $cur.CreationDate)) { $why.Add("$($p.Name) $id orphan"); break }
                    $cur = $par; $d++
                }
            }
        }
        $gateWhy = (@($why | Select-Object -First 5) -join ', ')
        if ($why.Count -eq 0) { $stage = 'gate-clean' }
    }

    if ($stage -ne 'gate-clean') {
        # ---- 2. PULSE or DEEP scan
        $deep = ($Mode -eq 'Deep')
        $stage = $(if ($deep) { 'deep' } else { 'pulse' })
        $res = & $runScan $deep $(if ($deep) { $DeepSamples } else { $PulseSamples }) $(if ($deep) { $DeepInterval } else { $PulseInterval })
        $first = & $getCandidates $res $deep
        $final = [ordered]@{}
        foreach ($k in $first.Keys) { if (-not $first[$k].Confirm) { $final[$k] = $first[$k] } }
        $needConfirm = @($first.Keys | Where-Object { $first[$_].Confirm })
        # ---- 3. CONFIRM: only findings seen in both scans alert (the second scan's numbers are reported)
        if ($needConfirm.Count -gt 0) {
            $stage = 'confirm'
            $res2 = & $runScan $false $ConfirmSamples $ConfirmInterval
            $second = & $getCandidates $res2 $false
            foreach ($k in $needConfirm) { if ($second.Contains($k)) { $final[$k] = $second[$k] } }
            $res = $res2
        }
        foreach ($k in $final.Keys) { $alerts.Add($final[$k]) }
    }

    $sorted = @($alerts | Sort-Object Rank -Descending)
    $n = 0
    foreach ($a in $sorted) {
        $n++
        if ($n -gt $MaxToasts) { break }
        & $sendToast $a.Tag ('AI Rogue - ' + $a.Title) $a.L1 ($a.L2 + '  |  Review: ' + $GuiName)
    }
    if ($sorted.Count -gt $MaxToasts) { & $sendToast 'more' ('AI Rogue - {0} more alert(s)' -f ($sorted.Count - $MaxToasts)) 'Open the GUI or run Find-RogueProcess.ps1 for the full list.' '' }
    if ($sorted.Count -gt 0) { $exitCode = 10; if (@($sorted | Where-Object { $_.Rank -eq 3 }).Count -gt 0) { $exitCode = 20 } }
} catch {
    $exitCode = 1
    $errMsg = $_.Exception.Message
    try { & $sendToast 'error' 'AI Rogue - scheduled scan failed' $errMsg ('Mode ' + $Mode + ', stage ' + $stage) } catch { }
} finally {
    if ($owned) { try { $mutex.ReleaseMutex() } catch { } }
    $mutex.Dispose()
}

$line = ('{0} {1,-5} stage={2} exit={3} {4:N1}s alerts={5}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Mode, $stage, $exitCode, $sw.Elapsed.TotalSeconds, $alerts.Count)
if ($gateWhy) { $line += (' gate=[' + $gateWhy + ']') }
if ($alerts.Count) { $line += (' ' + (@($alerts | ForEach-Object { $_.Title }) -join ' ; ')) }
if ($exitCode -eq 1) { $line += (' error=' + $errMsg) }
if ($LogPath) {
    try {
        $dir = Split-Path -Parent $LogPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force }
        Add-Content -LiteralPath $LogPath -Value $line
    } catch { }
}
if ($ShowResult) { Write-Output $line }
exit $exitCode
