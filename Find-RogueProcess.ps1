# ==========================================================================
#  Find-RogueProcess.ps1  -  AI Rogue Process Detector (one-shot scan)
#  Author  : RichardEspiritu
#  Version : 1.1 (2026-12-13)  - adds watch mode (growth / leak / churn)
#  Mode    : READ-ONLY. Kills nothing, changes nothing, sends nothing.
#            Writes no file unless $ReportPath is set below.
#  Synopsis, notes and thresholds explained at the bottom of the script.
# ==========================================================================

# ------------------------------- Settings ---------------------------------
$ReportPath          = ''      # '' = no file. e.g. "$env:USERPROFILE\Desktop\RogueScan.txt"
$EmitResults         = $false  # $true = also output the findings as objects (used by the GUI)
$MinSeverity         = 'Low'   # Low | Medium | High  (hide findings below this)
$TopResource         = 25      # max resource findings printed
$TopSecurity         = 40      # max security findings printed
$CmdLineMax          = 220     # truncate command lines in evidence to this many chars

$WsWarnGB            = 2       # working set
$WsHighGB            = 8
$CommitWarnGB        = 4       # private committed bytes
$CommitHighGB        = 16
$VirtHighTB          = 8       # Win11 CFG reserves ~2-4 TB per 64-bit process normally
$CpuMinRuntimeMin    = 30      # sustained-CPU checks need at least this runtime
$CpuAvgCoreWarnPct   = 50      # average % of ONE core over the whole lifetime
$CpuAvgCoreHighPct   = 90
$HungMinHours        = 2       # long-running + CPU burn + almost no writes = hung/looping
$HungMinCpuSec       = 600
$HungMaxWriteMB      = 1
$HungMinAvgCorePct   = 15      # ...and averaging at least this % of one core (idle GUI apps excluded)
$HandleWarn          = 10000
$HandleHigh          = 50000
$ThreadWarn          = 500
$ThreadHigh          = 2000
$AgentShellMaxHours  = 2       # AI tool shells normally finish in minutes
$AllowlistFactor     = 4       # allowlisted apps need 4x the thresholds to be flagged

$WatchMode           = $true   # $true = sample several times to catch growth/leaks; $false = one-shot
$WatchSamples        = 2       # samples to take (2 = before/after; 3+ also checks for steady growth)
$WatchIntervalSec    = 5       # seconds between samples
$GrowWarnMBps        = 5       # commit growth rate, MB/s (5 MB/s = ~18 GB/hour)
$GrowHighMBps        = 50
$GrowMinMB           = 50      # ignore commit growth smaller than this across the whole window
$HandleGrowWarn      = 500     # handles gained across the window
$ThreadGrowWarn      = 50      # threads gained across the window
$CpuNowHighPct       = 90      # % of one core used DURING the window
$SpawnWarn           = 6       # child processes started + exited under one parent during the window
$SpawnHigh           = 20

$CheckSignatures     = $true
$SigSkipWindowsDir   = $true   # skip Authenticode on %SystemRoot% images (slow catalog checks)
$CheckNetwork        = $true
$CheckPersistence    = $true
$CheckModules        = $true
$PersistenceDays     = 7       # "recent" window for persistence items

$Allowlist   = @('claude','msedgewebview2','msedge','chrome','firefox','brave','opera','vivaldi','Memory Compression','MemCompression','vmmem','vmmemWSL','dwm','System','Idle','Registry','Secure System','smss','csrss','wininit','winlogon','services','lsass','LsaIso','svchost','explorer','MsMpEng','MpDefenderCoreService','SearchHost','SearchIndexer','StartMenuExperienceHost','ShellExperienceHost','fontdrvhost','sihost','ctfmon','RuntimeBroker','TextInputHost','audiodg','spoolsv','WmiPrvSE','dllhost','taskhostw','conhost','ms-teams','Teams','OUTLOOK','olk','WINWORD','EXCEL','POWERPNT','ONENOTE','Code','devenv','WindowsTerminal','OpenConsole','Taskmgr')
$ScriptHosts = @('powershell','pwsh','cmd','wscript','cscript','mshta','rundll32','regsvr32','certutil','bitsadmin','msbuild','installutil','regasm','regsvcs','wmic','forfiles','hh','powershell_ise')
$Runtimes    = @('node','python','pythonw','py','bash','sh','wsl','deno','bun','java','javaw','dotnet','ruby','perl','php','uv','uvx','go','cargo','npm','npx','tsx')
$AgentParents = @('claude','cursor','windsurf','codex','gemini','aider','ollama','goose','continue')
$TreeRoots   = @('explorer','services','wininit','winlogon','svchost','smss','System','userinit','sihost','claude','Code','Cursor','Windsurf','devenv','WindowsTerminal','OpenConsole','idea64','pycharm64','taskhostw','taskeng')

$AiRx      = '(?i)CLAUDE_CODE|__claudeCodeScript|claude|anthropic|modelcontextprotocol|mcp-server|[\\/_-]mcp\b|\bmcp[\\/_-]|ollama|openai|codex|aider|langchain|autogen|crewai|copilot|gemini-cli'
$AiShellRx = '(?i)CLAUDE_CODE_SHELL_LAUNCHER|__claudeCodeScript'
$McpRx     = '(?i)modelcontextprotocol|mcp-server|[\\/_-]mcp\b|\bmcp[\\/_-]|--stdio'
$DevRx     = '(?i)\bvite\b|webpack|next(\.js)?\s+dev|nodemon|ts-node|react-scripts\s+start|http\.server|uvicorn|flask\s+run|live-server|parcel\s|esbuild.*--serve|npm(-cli\.js)?"?\s+(run\s+)?(dev|start|serve)\b'
$EncRx     = '(?i)\s-e(?:c|n\w*)?\s+"?([A-Za-z0-9+/=]{16,})'
$DumpRx    = '(?i)sekurlsa|mimikatz|lsadump|procdump.*lsass|comsvcs(\.dll)?.{0,40}minidump|minidump.{0,40}lsass|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|ntds\.dit|vssadmin.{0,30}create\s+shadow'
$CredRx    = '(?i)\.ssh[\\/]|id_rsa|id_ed25519|id_ecdsa|\\Login Data|\\Cookies\b|\\Local State|key4\.db|logins\.json|\\Microsoft\\Credentials|\\Microsoft\\Protect|vaultcmd|cmdkey\s+/list|Get-StoredCredential|CredRead|ProtectedData|\.kdbx|\.aws[\\/]credentials|\.git-credentials|\.netrc'
$HookRx    = '(?i)Get-Clipboard|Forms\.Clipboard|GetClipboardData|CopyFromScreen|GetAsyncKeyState|SetWindowsHookEx|keylog|PrintWindow'
$DownRx    = '(?i)FromBase64String|\bIEX\b|Invoke-Expression|DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|\biwr\b|Start-BitsTransfer|-w(indowstyle)?\s+h(idden)?\b'
$PrivRx    = '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.0\.0\.0$|::1$|::$|fe80:|f[cd][0-9a-f]{2}:|::ffff:(127|10|192\.168)\.)'
$LoopRx    = '^(127\.|::1$|::ffff:127\.)'

# ------------------------------- Setup ------------------------------------
$sw  = [Diagnostics.Stopwatch]::StartNew()
$now = Get-Date
if ($ReportPath) { try { Start-Transcript -LiteralPath $ReportPath -Force | Out-Null } catch { Write-Host ("Could not start report file: " + $_.Exception.Message) -ForegroundColor Yellow; $ReportPath = '' } }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$limits  = New-Object System.Collections.Generic.List[string]
$resF    = New-Object System.Collections.Generic.List[object]
$secF    = New-Object System.Collections.Generic.List[object]
$sevRank = @{ 'High' = 3; 'Medium' = 2; 'Low' = 1 }
$confW   = @{ 'confirmed' = 900; 'suspicious' = 400; 'heuristic' = 100 }
$minRank = $sevRank[$MinSeverity]; if (-not $minRank) { $minRank = 1 }
$cores   = [Environment]::ProcessorCount
$agentSet = @{}; foreach ($a in $AgentParents) { $agentSet[$a.ToLower()] = $true }
$allowSet = @{}; foreach ($a in $Allowlist)   { $allowSet[$a.ToLower()] = $true }
$hostSet  = @{}; foreach ($a in $ScriptHosts) { $hostSet[$a.ToLower()]  = $true }
$rtSet    = @{}; foreach ($a in $Runtimes)    { $rtSet[$a.ToLower()]    = $true }
$rootSet  = @{}; foreach ($a in $TreeRoots)   { $rootSet[$a.ToLower()]  = $true }
$winDirL  = ($env:SystemRoot.TrimEnd('\') + '\').ToLower()
$pfL      = ($env:ProgramFiles.TrimEnd('\') + '\').ToLower()
$pf86L    = ('' + ${env:ProgramFiles(x86)}).TrimEnd('\').ToLower() + '\'
$appsL    = $pfL + 'windowsapps\'
$badRoots = @(@($env:TEMP, $env:TMP, (Join-Path $env:LOCALAPPDATA 'Temp'), (Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:USERPROFILE 'Downloads'), $env:PUBLIC, (Join-Path $env:SystemDrive 'Users\Public'), (Join-Path $env:SystemDrive '$Recycle.Bin'), (Join-Path $env:SystemDrive 'PerfLogs')) | Where-Object { $_ } | ForEach-Object { ($_.TrimEnd('\') + '\').ToLower() } | Sort-Object -Unique)
$rootLevel = @(@($env:LOCALAPPDATA, $env:APPDATA, $env:ProgramData) | Where-Object { $_ } | ForEach-Object { ($_.TrimEnd('\') + '\').ToLower() })
$badPathRx = '(?i)(' + ((@($badRoots | ForEach-Object { [regex]::Escape($_) })) -join '|') + '|\\appdata\\local\\temp\\|\\windows\\temp\\|\\downloads\\|\\users\\public\\|%temp%|%tmp%|\$env:te?mp)'

Write-Host ''
Write-Host '=== AI Rogue Process Detector  (read-only scan) ===' -ForegroundColor White
Write-Host ('Host {0} | Elevated: {1} | PowerShell {2} | {3}' -f $env:COMPUTERNAME, $isAdmin, $PSVersionTable.PSVersion, $now.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor Gray
if (-not $isAdmin) { $limits.Add('Not elevated: command lines/paths of SYSTEM and other users'' processes may be hidden, some scheduled tasks invisible, and module lists of elevated processes unreadable. Re-run as admin for full coverage.') }

# ------------------------------- 1. Processes -----------------------------
$nSamples = 1; if ($WatchMode) { $nSamples = [math]::Max(2, [int]$WatchSamples) }
if ($nSamples -gt 1) { Write-Host ('[1/5] Watch mode: sampling the process table {0}x, {1} s apart...' -f $nSamples, $WatchIntervalSec) -ForegroundColor DarkGray } else { Write-Host '[1/5] Reading process table (one-shot)...' -ForegroundColor DarkGray }
$samples = New-Object System.Collections.Generic.List[object]
for ($k = 1; $k -le $nSamples; $k++) {
    try { $snap = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop); $samples.Add([pscustomobject]@{ T = (Get-Date); P = $snap }) } catch { Write-Host ('Cannot read Win32_Process: ' + $_.Exception.Message) -ForegroundColor Red }
    if ($k -lt $nSamples) { Start-Sleep -Seconds $WatchIntervalSec }
}
$procs = @(); if ($samples.Count -gt 0) { $procs = @($samples[$samples.Count - 1].P); $now = $samples[$samples.Count - 1].T }

# watch deltas: keyed by PID + start time so a reused PID is never compared with a different process
$watch = @{}; $churn = @{}; $winSec = 0; $wNew = 0; $wGone = 0
if ($samples.Count -ge 2) {
    $winSec = ($samples[$samples.Count - 1].T - $samples[0].T).TotalSeconds
    $idx = New-Object System.Collections.Generic.List[object]
    foreach ($sm in $samples) { $h = @{}; foreach ($x in $sm.P) { $ck = '' + $x.ProcessId + '|'; if ($x.CreationDate) { $ck += $x.CreationDate.Ticks }; $h[$ck] = $x }; $idx.Add($h) }
    $hFirst = $idx[0]; $hLast = $idx[$idx.Count - 1]
    foreach ($ck in @($hLast.Keys)) {
        $sb = $hFirst[$ck]; $se = $hLast[$ck]
        if (-not $sb) { continue }
        $steps = @(); for ($j = 1; $j -lt $idx.Count; $j++) { $p0 = $idx[$j - 1][$ck]; $p1 = $idx[$j][$ck]; if ($p0 -and $p1) { $steps += ([double]$p1.PageFileUsage - [double]$p0.PageFileUsage) } }
        $watch[[int]$se.ProcessId] = [pscustomobject]@{
            dWS     = [double]$se.WorkingSetSize - [double]$sb.WorkingSetSize
            dCommit = ([double]$se.PageFileUsage - [double]$sb.PageFileUsage) * 1KB
            dH      = [int]$se.HandleCount - [int]$sb.HandleCount
            dT      = [int]$se.ThreadCount - [int]$sb.ThreadCount
            dCpu    = (([double]$se.KernelModeTime + [double]$se.UserModeTime) - ([double]$sb.KernelModeTime + [double]$sb.UserModeTime)) / 1e7
            dWrite  = [double]$se.WriteTransferCount - [double]$sb.WriteTransferCount
            Steady  = ($steps.Count -ge 2 -and @($steps | Where-Object { $_ -le 0 }).Count -eq 0)
        }
    }
    $allKeys = @{}; foreach ($h in $idx) { foreach ($ck in $h.Keys) { $allKeys[$ck] = $h[$ck] } }
    foreach ($ck in @($allKeys.Keys)) {
        $inFirst = $hFirst.ContainsKey($ck); $inLast = $hLast.ContainsKey($ck)
        if ($inFirst -and $inLast) { continue }
        $cx = $allKeys[$ck]; $pp = [int]$cx.ParentProcessId
        if (-not $churn.ContainsKey($pp)) { $churn[$pp] = [pscustomobject]@{ New = 0; Gone = 0; Names = @{} } }
        if (-not $inFirst) { $churn[$pp].New++; $wNew++ }
        if (-not $inLast) { $churn[$pp].Gone++; $wGone++ }
        $cn = [string]$cx.Name; if (-not $churn[$pp].Names.ContainsKey($cn)) { $churn[$pp].Names[$cn] = 0 }; $churn[$pp].Names[$cn]++
    }
    $limits.Add(('Watch mode saw processes alive at sample time only; children that started and exited between samples ({0} s apart) are invisible. Raise $WatchSamples for finer churn detection.' -f $WatchIntervalSec))
}
$byId = @{}; $kids = @{}
foreach ($pr in $procs) { $byId[[int]$pr.ProcessId] = $pr }
foreach ($pr in $procs) { $pp = [int]$pr.ParentProcessId; if ($byId.ContainsKey($pp) -and $pp -ne [int]$pr.ProcessId) { if (-not $kids.ContainsKey($pp)) { $kids[$pp] = 0 }; $kids[$pp]++ } }
$selfIds = @{}; $c = $PID; $d = 0
while ($c -and $byId.ContainsKey([int]$c) -and $d -lt 15 -and -not $selfIds.ContainsKey([int]$c)) { $selfIds[[int]$c] = $true; $c = [int]$byId[[int]$c].ParentProcessId; $d++ }
$hiddenCmd = @($procs | Where-Object { [int]$_.ProcessId -gt 4 -and -not $_.CommandLine }).Count
if ($hiddenCmd -gt 0 -and -not $isAdmin) { $limits.Add("$hiddenCmd processes did not expose a command line to this non-elevated session.") }

# ------------------------------- 2. Network -------------------------------
$net = @{}
if ($CheckNetwork) {
    Write-Host '[2/5] Mapping TCP connections to owning processes...' -ForegroundColor DarkGray
    $rows = New-Object System.Collections.Generic.List[object]
    $gotNet = $false
    try {
        foreach ($t in @(Get-NetTCPConnection -ErrorAction Stop)) { $rows.Add([pscustomobject]@{ L = [string]$t.LocalAddress; LP = [int]$t.LocalPort; R = [string]$t.RemoteAddress; RP = [int]$t.RemotePort; S = [string]$t.State; Id = [int]$t.OwningProcess }) }
        $gotNet = $true
    } catch { }
    if (-not $gotNet) {
        try {
            foreach ($line in @(netstat.exe -ano)) {
                if ($line -match '^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$') {
                    $la = $Matches[1]; $ra = $Matches[2]; $st = $Matches[3]; $oid = [int]$Matches[4]
                    $i1 = $la.LastIndexOf(':'); $i2 = $ra.LastIndexOf(':')
                    if ($st -eq 'LISTENING') { $st = 'Listen' } elseif ($st -eq 'ESTABLISHED') { $st = 'Established' }
                    $rp = 0; [void][int]::TryParse($ra.Substring($i2 + 1), [ref]$rp)
                    $rows.Add([pscustomobject]@{ L = $la.Substring(0, $i1).Trim('[', ']'); LP = [int]$la.Substring($i1 + 1); R = $ra.Substring(0, $i2).Trim('[', ']'); RP = $rp; S = $st; Id = $oid })
                }
            }
            $gotNet = $true
            $limits.Add('Get-NetTCPConnection unavailable; used netstat -ano fallback.')
        } catch { $limits.Add('Network check failed: ' + $_.Exception.Message) }
    }
    foreach ($r in $rows) {
        if (-not $net.ContainsKey($r.Id)) { $net[$r.Id] = [pscustomobject]@{ Listen = New-Object System.Collections.Generic.List[string]; ListenLoop = New-Object System.Collections.Generic.List[string]; Ext = New-Object System.Collections.Generic.List[string] } }
        $n = $net[$r.Id]
        if ($r.S -eq 'Listen') {
            $ep = "$($r.L):$($r.LP)"
            if ($r.L -match $LoopRx) { if (-not $n.ListenLoop.Contains($ep)) { $n.ListenLoop.Add($ep) } } else { if (-not $n.Listen.Contains($ep)) { $n.Listen.Add($ep) } }
        } elseif ($r.S -eq 'Established' -and $r.R -notmatch $PrivRx) {
            $ep = "$($r.R):$($r.RP)"
            if (-not $n.Ext.Contains($ep)) { $n.Ext.Add($ep) }
        }
    }
}

# ------------------------------- 3. Signatures ----------------------------
$sig = @{}
if ($CheckSignatures) {
    Write-Host '[3/5] Checking Authenticode signatures of running images...' -ForegroundColor DarkGray
    $paths = @($procs | Where-Object { $_.ExecutablePath } | ForEach-Object { [string]$_.ExecutablePath } | Sort-Object -Unique)
    foreach ($pth in $paths) {
        $pl = $pth.ToLower()
        if ($SigSkipWindowsDir -and $pl.StartsWith($winDirL)) { continue }
        if ($pl.StartsWith($appsL)) { continue }
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $pth -ErrorAction Stop
            $subj = ''; if ($s.SignerCertificate) { $subj = ($s.SignerCertificate.Subject -replace '^CN="?([^",]+).*$', '$1') }
            $sig[$pl] = [pscustomobject]@{ Status = [string]$s.Status; Signer = $subj }
        } catch { $sig[$pl] = [pscustomobject]@{ Status = 'Unreadable'; Signer = '' } }
    }
    if ($SigSkipWindowsDir) { $limits.Add('Signature check skipped images under ' + $env:SystemRoot + ' and MSIX WindowsApps (set $SigSkipWindowsDir = $false to include; slower).') }
}

# ------------------------------- 4. Score processes -----------------------
Write-Host '[4/5] Scoring processes (resource + security)...' -ForegroundColor DarkGray
$topRate = 0; $topGrow = ''
foreach ($pr in $procs) {
    $id = [int]$pr.ProcessId
    if ($id -le 4 -or $selfIds.ContainsKey($id)) { continue }
    $name  = [string]$pr.Name
    $baseL = ($name -replace '\.exe$', '').ToLower()
    $cmd   = [string]$pr.CommandLine
    $path  = [string]$pr.ExecutablePath
    $pathL = $path.ToLower()
    $isAllow = $allowSet.ContainsKey($baseL)
    $isHost  = $hostSet.ContainsKey($baseL)
    $isRt    = $rtSet.ContainsKey($baseL)
    $inWin   = ($path -and $pathL.StartsWith($winDirL))
    $inPF    = ($path -and ($pathL.StartsWith($pfL) -or $pathL.StartsWith($pf86L)))
    $ppid    = [int]$pr.ParentProcessId
    $par     = $byId[$ppid]
    $parTxt  = "parent PID $ppid (exited)"; if ($par) { $parTxt = "parent $($par.Name) PID $ppid" }
    $cmdShow = $cmd; if ($cmdShow.Length -gt $CmdLineMax) { $cmdShow = $cmdShow.Substring(0, $CmdLineMax) + '...' }
    $dec = ''
    if (($baseL -eq 'powershell' -or $baseL -eq 'pwsh') -and $cmd -match $EncRx) { try { $dec = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])) } catch { $dec = '' } }
    $decShow = ($dec -replace '\s+', ' '); if ($decShow.Length -gt 160) { $decShow = $decShow.Substring(0, 160) + '...' }
    $nInfo = $net[$id]

    # ---- metrics
    $ws      = [double]$pr.WorkingSetSize
    $priv    = [double]$pr.PrivatePageCount
    $commit  = [double]$pr.PageFileUsage * 1KB
    $peakC   = [double]$pr.PeakPageFileUsage * 1KB
    $virt    = [double]$pr.VirtualSize
    $cpuSec  = ([double]$pr.KernelModeTime + [double]$pr.UserModeTime) / 1e7
    $runSec  = 0; if ($pr.CreationDate) { $runSec = ($now - $pr.CreationDate).TotalSeconds }
    $runH    = $runSec / 3600
    $avgCore = 0; if ($runSec -gt 60) { $avgCore = $cpuSec / $runSec * 100 }
    $writeMB = [double]$pr.WriteTransferCount / 1MB
    $hc      = [int]$pr.HandleCount
    $tc      = [int]$pr.ThreadCount
    $f = 1; if ($isAllow) { $f = $AllowlistFactor }

    # ---- AI / agent tagging
    $isAiShell = ($cmd -match $AiShellRx)
    $isEnc     = ($dec -ne '')
    $isMcp     = (($isRt -or $isHost) -and $cmd -match $McpRx)
    $isDev     = (($isRt -or $isHost) -and $cmd -match $DevRx)
    $agentKid  = $false; $cur = $par; $depth = 0
    while ($cur -and $depth -lt 3) { if ($agentSet.ContainsKey(([string]$cur.Name -replace '\.exe$', '').ToLower())) { $agentKid = $true; break }; $cur = $byId[[int]$cur.ParentProcessId]; $depth++ }
    $isAi      = (-not $isAllow) -and ($isAiShell -or $isMcp -or $isDev -or (($isRt -or $isHost) -and ($agentKid -or $cmd -match $AiRx -or $dec -match $AiRx)))
    $tags = New-Object System.Collections.Generic.List[string]
    if ($isAiShell) { $tags.Add('Claude-Code-shell') } elseif ($isMcp) { $tags.Add('MCP-server') } elseif ($isDev) { $tags.Add('dev-server') } elseif ($isAi) { $tags.Add('AI-agent') }
    if ($isEnc) { $tags.Add('EncodedCommand') }

    # ---- orphan detection (only meaningful for shells/runtimes)
    $orphan = $false; $orphanTxt = ''
    if (($isHost -or $isRt) -and -not $isAllow -and $ppid -gt 4) {
        if (-not $par -or ($par.CreationDate -and $pr.CreationDate -and $par.CreationDate -gt $pr.CreationDate)) {
            $orphan = $true; $orphanTxt = "direct parent PID $ppid has exited"
        } else {
            $cur = $par; $depth = 0
            while ($cur -and $depth -lt 10) {
                $cb = ([string]$cur.Name -replace '\.exe$', '').ToLower()
                if ($rootSet.ContainsKey($cb)) { break }
                $cp = $byId[[int]$cur.ParentProcessId]
                if (-not $cp -or ($cp.CreationDate -and $cur.CreationDate -and $cp.CreationDate -gt $cur.CreationDate)) { $orphan = $true; $orphanTxt = "ancestor $($cur.Name) PID $($cur.ProcessId) lost its own parent (PID $($cur.ParentProcessId) exited)"; break }
                $cur = $cp; $depth++
            }
        }
    }

    # ---- resource scoring
    $score = 0; $rs = New-Object System.Collections.Generic.List[object]
    if ($ws -ge $WsHighGB * $f * 1GB) { $score += 30; $rs.Add(@(30, ('working set {0:N1} GB (>= {1} GB)' -f ($ws / 1GB), ($WsHighGB * $f)))) } elseif ($ws -ge $WsWarnGB * $f * 1GB) { $score += 10; $rs.Add(@(10, ('working set {0:N1} GB (>= {1} GB)' -f ($ws / 1GB), ($WsWarnGB * $f)))) }
    if ($commit -ge $CommitHighGB * $f * 1GB) { $score += 30; $rs.Add(@(30, ('committed {0:N1} GB (>= {1} GB)' -f ($commit / 1GB), ($CommitHighGB * $f)))) } elseif ($commit -ge $CommitWarnGB * $f * 1GB) { $score += 10; $rs.Add(@(10, ('committed {0:N1} GB (>= {1} GB)' -f ($commit / 1GB), ($CommitWarnGB * $f)))) }
    if ($commit -ge $CommitWarnGB * $f * 1GB -and $commit -ge 2 * $ws) { $score += 10; $rs.Add(@(10, ('committed {0:N1} GB is {1:N0}x the working set: memory allocated but untouched/paged out - typical leak' -f ($commit / 1GB), ($commit / [math]::Max($ws, 1))))) }
    if (-not $isAllow -and $virt -ge $VirtHighTB * 1TB) { $score += 20; $rs.Add(@(20, ('virtual address space {0:N1} TB reserved (normal CFG baseline is ~2-4 TB)' -f ($virt / 1TB)))) }
    if ($runSec -ge $CpuMinRuntimeMin * 60) {
        if ($avgCore -ge $CpuAvgCoreHighPct * [math]::Min($f, 1.5)) { $score += 35; $rs.Add(@(35, ('pegging CPU: avg {0:N0}% of one core for {1:N1} h ({2:N0} CPU-s)' -f $avgCore, $runH, $cpuSec))) } elseif ($avgCore -ge $CpuAvgCoreWarnPct * [math]::Min($f, 1.5)) { $score += 25; $rs.Add(@(25, ('sustained CPU: avg {0:N0}% of one core for {1:N1} h ({2:N0} CPU-s)' -f $avgCore, $runH, $cpuSec))) }
    }
    if (-not $isAllow -and $runH -ge $HungMinHours -and $cpuSec -ge $HungMinCpuSec -and $avgCore -ge $HungMinAvgCorePct -and $writeMB -lt $HungMaxWriteMB) { $score += 25; $rs.Add(@(25, ('ran {0:N1} h, burned {1:N0} CPU-s, but wrote only {2:N2} MB: likely hung/looping' -f $runH, $cpuSec, $writeMB))) }
    if ($hc -ge $HandleHigh * $f) { $score += 30; $rs.Add(@(30, ('{0:N0} handles (>= {1:N0}): handle leak' -f $hc, ($HandleHigh * $f)))) } elseif ($hc -ge $HandleWarn * $f) { $score += 15; $rs.Add(@(15, ('{0:N0} handles (>= {1:N0})' -f $hc, ($HandleWarn * $f)))) }
    if ($tc -ge $ThreadHigh * $f) { $score += 25; $rs.Add(@(25, ('{0:N0} threads (>= {1:N0}): thread leak' -f $tc, ($ThreadHigh * $f)))) } elseif ($tc -ge $ThreadWarn * $f) { $score += 10; $rs.Add(@(10, ('{0:N0} threads (>= {1:N0})' -f $tc, ($ThreadWarn * $f)))) }
    # ---- watch-mode signals (growth / CPU right now)
    $wt = $watch[$id]; $cpuNow = -1; $rate = 0
    if ($wt -and $winSec -gt 0) {
        $cpuNow = $wt.dCpu / $winSec * 100
        $rate = $wt.dCommit / 1MB / $winSec
        if ($wt.dCommit -ge $GrowMinMB * 1MB) {
            $gTxt = ('commit GROWING +{0:N0} MB in {1:N0} s ({2:N1} MB/s = ~{3:N1} GB/hour)' -f ($wt.dCommit / 1MB), $winSec, $rate, ($rate * 3600 / 1024))
            if ($rate -ge $GrowHighMBps * $f) { $score += 35; $rs.Add(@(35, $gTxt)) } elseif ($rate -ge $GrowWarnMBps * $f) { $score += 20; $rs.Add(@(20, $gTxt)) } else { $score += 10; $rs.Add(@(10, $gTxt)) }
            if ($wt.Steady) { $score += 10; $rs.Add(@(10, ('commit grew in every one of {0} intervals: steady leak shape' -f ($samples.Count - 1)))) }
            if ($rate -gt $topRate -and -not $selfIds.ContainsKey($id)) { $topRate = $rate; $topGrow = "$name PID $id" }
        }
        if ($wt.dH -ge $HandleGrowWarn * $f) { $score += 15; $rs.Add(@(15, ('handles growing: +{0:N0} in {1:N0} s' -f $wt.dH, $winSec))) }
        if ($wt.dT -ge $ThreadGrowWarn * $f) { $score += 15; $rs.Add(@(15, ('threads growing: +{0:N0} in {1:N0} s' -f $wt.dT, $winSec))) }
        if ($cpuNow -ge $CpuNowHighPct * [math]::Min($f, 1.5) -and $runSec -ge $CpuMinRuntimeMin * 60) { $score += 15; $rs.Add(@(15, ('still pegging right now: {0:N0}% of one core during the {1:N0} s window' -f $cpuNow, $winSec))) }
    }
    $resourceHit = ($score -gt 0)
    $ch = $churn[$id]
    if ($ch -and -not $isAllow -and -not ($inWin -and -not $isHost)) {
        $tot = $ch.New + $ch.Gone
        $topKids = (@($ch.Names.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Key) x$($_.Value)" }) -join ', ')
        $cTxt = ('spawn churn: {0} child process(es) started, {1} exited in {2:N0} s ({3})' -f $ch.New, $ch.Gone, $winSec, $topKids)
        if ($tot -ge $SpawnHigh) { $score += 30; $rs.Add(@(30, $cTxt)) } elseif ($tot -ge $SpawnWarn) { $score += 15; $rs.Add(@(15, $cTxt)) }
    }
    if ($orphan) { $score += 15; $rs.Add(@(15, ('orphaned: ' + $orphanTxt))) }
    if ($orphan -and $isAi) { $score += 15; $rs.Add(@(15, 'AI/agent leftover: the session that launched it is gone')) }
    if ($isAiShell -and $runH -ge $AgentShellMaxHours) { $score += 20; $rs.Add(@(20, ('Claude Code tool shell alive for {0:N1} h (tool calls normally finish in minutes)' -f $runH))) } elseif ($isEnc -and -not $isMcp -and $runH -ge $AgentShellMaxHours) { $score += 10; $rs.Add(@(10, ('-EncodedCommand shell alive for {0:N1} h' -f $runH))) }
    if ($isAi -and $resourceHit) { $score += 10; $rs.Add(@(10, 'AI/agent process with abnormal resource use')) }
    if ($orphan -and $nInfo -and ($nInfo.Listen.Count + $nInfo.ListenLoop.Count) -gt 0) { $score += 10; $rs.Add(@(10, ('orphan still LISTENING on ' + ((@($nInfo.Listen) + @($nInfo.ListenLoop) | Select-Object -First 4) -join ', ')))) }

    if ($score -ge 10) {
        $sev = 'Low'; if ($score -ge 50) { $sev = 'High' } elseif ($score -ge 25) { $sev = 'Medium' }
        if ($sevRank[$sev] -ge $minRank) {
            $top = @($rs | Sort-Object { $_[0] } -Descending)
            $gi = -1; for ($j = 0; $j -lt $top.Count; $j++) { if ($top[$j][1] -like 'commit GROWING*') { $gi = $j; break } }
            if ($gi -gt 0) { $g = $top[$gi]; $top = @($g) + @($top | Where-Object { -not [object]::ReferenceEquals($_, $g) }) }
            $why = $top[0][1]; if ($top.Count -gt 1) { $why += " (+$($top.Count - 1) more signal(s))" }
            $ev = New-Object System.Collections.Generic.List[string]
            $ev.Add(('WS {0:N2} GB | private {1:N2} GB | commit {2:N2} GB (peak {3:N2}) | virtual {4:N0} GB' -f ($ws / 1GB), ($priv / 1GB), ($commit / 1GB), ($peakC / 1GB), ($virt / 1GB)))
            $ev.Add(('CPU {0:N0} s over {1:N1} h (avg {2:N0}% of 1 core, {3:N1}% of {4} cores) | wrote {5:N1} MB | handles {6:N0} | threads {7:N0}' -f $cpuSec, $runH, $avgCore, ($avgCore / $cores), $cores, $writeMB, $hc, $tc))
            if ($wt -and $winSec -gt 0) { $ev.Add(('watch {0:N0} s: WS {1:+#,0;-#,0;0} MB | commit {2:+#,0;-#,0;0} MB ({3:N1} MB/s) | CPU now {4:N0}% of 1 core | handles {5:+#,0;-#,0;0} | threads {6:+#,0;-#,0;0} | wrote {7:N1} MB' -f $winSec, ($wt.dWS / 1MB), ($wt.dCommit / 1MB), $rate, $cpuNow, $wt.dH, $wt.dT, ($wt.dWrite / 1MB))) }
            foreach ($x in @($top | Select-Object -Skip 1)) { $ev.Add('+ ' + $x[1]) }
            $ev.Add($parTxt + ' | children ' + [int]$kids[$id] + ' | started ' + $(if ($pr.CreationDate) { $pr.CreationDate.ToString('yyyy-MM-dd HH:mm') } else { '?' }))
            if ($path) { $ev.Add('path: ' + $path) }
            if ($cmdShow) { $ev.Add('cmd : ' + $cmdShow) }
            if ($decShow) { $ev.Add('decoded -EncodedCommand: ' + $decShow) }
            if ($nInfo -and ($nInfo.Listen.Count + $nInfo.ListenLoop.Count) -gt 0) { $ev.Add('listening: ' + ((@($nInfo.Listen) + @($nInfo.ListenLoop) | Select-Object -First 6) -join ', ')) }
            $fx = New-Object System.Collections.Generic.List[string]
            $fx.Add("Get-CimInstance Win32_Process -Filter 'ProcessId=$id' | Format-List ProcessId,ParentProcessId,CreationDate,CommandLine   # verify first")
            $fx.Add("Stop-Process -Id $id -Force")
            if ([int]$kids[$id] -gt 0) { $fx.Add("taskkill /PID $id /T /F   # also ends its $([int]$kids[$id]) child process(es)") }
            $resF.Add([pscustomobject]@{ Sev = $sev; Score = $score; Name = $name; Id = $id; Tags = ($tags -join ','); Why = $why; Evidence = $ev; Fix = $fx; Weight = ($sevRank[$sev] * 1000 + 500 + [math]::Min($score, 400) / 4) })
        }
    }

    # ---- security checks
    $s = $null; if ($path) { $s = $sig[$pathL] }
    $sigTxt = 'signature: not checked'; if ($s) { $sigTxt = 'signature: ' + $s.Status; if ($s.Signer) { $sigTxt += ' (' + $s.Signer + ')' } }
    $unsigned = ($s -and $s.Status -eq 'NotSigned')
    $badHit = ''
    if ($path) {
        foreach ($r in $badRoots) { if ($pathL.StartsWith($r)) { $badHit = $r; break } }
        if (-not $badHit) { $pdir = ([IO.Path]::GetDirectoryName($path)).ToLower().TrimEnd('\') + '\'; foreach ($r in $rootLevel) { if ($pdir -eq $r) { $badHit = $r + ' (root level)'; break } } }
    }
    $baseEv = @(('path: ' + $path), $sigTxt)
    if ($cmdShow) { $baseEv += ('cmd : ' + $cmdShow) }
    $hashFix = "Get-FileHash -LiteralPath '$($path -replace "'", "''")' -Algorithm SHA256   # look the hash up yourself; nothing is uploaded"

    if ($badHit) {
        $sv = 'Medium'; if ($unsigned -or ($s -and $s.Status -eq 'HashMismatch')) { $sv = 'High' }
        $secF.Add([pscustomobject]@{ Sev = $sv; Conf = 'suspicious'; Title = 'Image runs from user-writable/temp location'; Name = $name; Id = $id; Evidence = $baseEv; Why = "Executables launched from $badHit are a classic malware/dropper pattern and are not protected by install-location ACLs."; Fix = @($hashFix, "Stop-Process -Id $id -Force") })
    }
    if ($s -and $s.Status -eq 'HashMismatch') {
        $secF.Add([pscustomobject]@{ Sev = 'High'; Conf = 'confirmed'; Title = 'Authenticode hash mismatch'; Name = $name; Id = $id; Evidence = $baseEv; Why = 'The file was modified after it was signed - tampered or corrupted binary.'; Fix = @($hashFix, "Stop-Process -Id $id -Force") })
    } elseif ($s -and $s.Status -eq 'NotTrusted') {
        $secF.Add([pscustomobject]@{ Sev = 'Medium'; Conf = 'suspicious'; Title = 'Signature not trusted'; Name = $name; Id = $id; Evidence = $baseEv; Why = 'Signed by a certificate that does not chain to a trusted root (self-signed or untrusted publisher).'; Fix = @($hashFix) })
    } elseif ($unsigned -and -not $badHit -and -not $inPF) {
        $secF.Add([pscustomobject]@{ Sev = 'Low'; Conf = 'heuristic'; Title = 'Unsigned executable in a user-writable location'; Name = $name; Id = $id; Evidence = $baseEv; Why = 'No Authenticode signature and lives outside Program Files/Windows; common for dev tools, but nothing vouches for it.'; Fix = @($hashFix) })
    }

    if ($nInfo -and -not $inWin) {
        $ext = @($nInfo.Ext); $lis = @($nInfo.Listen)
        $risky = ($unsigned -or $badHit)
        if ($ext.Count -gt 0 -and ($isHost -or $risky -or $isRt)) {
            $sv = 'Low'; $cf = 'heuristic'
            if ($isHost -or $risky) { $sv = 'Medium'; $cf = 'suspicious' }
            if ($isHost -and $risky) { $sv = 'High' }
            if ($isAi -and -not $orphan -and -not $risky) { $sv = 'Low'; $cf = 'heuristic' }
            $ev2 = @($baseEv) + ('external TCP: ' + (($ext | Select-Object -First 8) -join ', ') + $(if ($ext.Count -gt 8) { " (+$($ext.Count - 8) more)" } else { '' }))
            if ($decShow) { $ev2 += ('decoded -EncodedCommand: ' + $decShow) }
            $wy = 'Script host / runtime talking to the internet directly; normal for an AI agent or MCP server you started, not for a stray shell.'
            if ($risky) { $wy = 'Unsigned or temp-located binary with live internet connections.' }
            $secF.Add([pscustomobject]@{ Sev = $sv; Conf = $cf; Title = 'Outbound internet connections'; Name = $name; Id = $id; Evidence = $ev2; Why = $wy; Fix = @("Get-NetTCPConnection -OwningProcess $id | Format-Table LocalPort,RemoteAddress,RemotePort,State", "Stop-Process -Id $id -Force") })
        }
        if ($lis.Count -gt 0 -and -not $isAllow -and ($path -or $isHost -or $isRt) -and -not ($inPF -and -not $unsigned -and -not $isHost -and -not $isRt)) {
            $sv = 'Low'; $cf = 'heuristic'; if ($isHost -or $risky) { $sv = 'Medium'; $cf = 'suspicious' }
            $wy = 'Accepts connections on all/LAN interfaces, so other machines on the network can reach it.'
            if ($isDev -or $isAi) { $wy = 'Dev server / agent bound to all interfaces instead of 127.0.0.1 - reachable from your network.' }
            $secF.Add([pscustomobject]@{ Sev = $sv; Conf = $cf; Title = 'Listening on a non-loopback port'; Name = $name; Id = $id; Evidence = (@($baseEv) + ('listening: ' + (($lis | Select-Object -First 8) -join ', '))); Why = $wy; Fix = @("Get-NetTCPConnection -OwningProcess $id -State Listen | Format-Table LocalAddress,LocalPort", "Stop-Process -Id $id -Force") })
        }
    }

    $scan = $cmd + ' ' + $dec
    if ($scan.Trim()) {
        if ($scan -match $DumpRx) {
            $secF.Add([pscustomobject]@{ Sev = 'High'; Conf = 'suspicious'; Title = 'Credential-dumping keywords in command line'; Name = $name; Id = $id; Evidence = (@($baseEv) + ('matched: ' + $Matches[0]) + $(if ($decShow) { 'decoded: ' + $decShow } else { @() })); Why = 'Command line references LSASS/SAM dumping or known credential-theft tooling.'; Fix = @("Stop-Process -Id $id -Force", 'Then investigate how it started (parent, scheduled tasks, Run keys).') })
        } elseif (-not $isAllow -and $scan -match $CredRx) {
            $secF.Add([pscustomobject]@{ Sev = 'Low'; Conf = 'heuristic'; Title = 'Touches credential stores / keys'; Name = $name; Id = $id; Evidence = (@($baseEv) + ('matched: ' + $Matches[0]) + $(if ($decShow) { 'decoded: ' + $decShow } else { @() })); Why = 'Command line references SSH keys, browser credential DBs, DPAPI or the credential vault (heuristic, not proof).'; Fix = @("Get-CimInstance Win32_Process -Filter 'ProcessId=$id' | Format-List CommandLine") })
        }
        if (-not $isAllow -and $scan -match $HookRx) {
            $secF.Add([pscustomobject]@{ Sev = 'Low'; Conf = 'heuristic'; Title = 'Clipboard / screen / keyboard access'; Name = $name; Id = $id; Evidence = (@($baseEv) + ('matched: ' + $Matches[0])); Why = 'Command line uses clipboard, screen capture or keyboard-hook APIs (heuristic, not proof).'; Fix = @("Stop-Process -Id $id -Force") })
        }
        if ($isHost -and -not $isAi -and $scan -match $DownRx) {
            $secF.Add([pscustomobject]@{ Sev = 'Medium'; Conf = 'suspicious'; Title = 'Download/obfuscation pattern in script host'; Name = $name; Id = $id; Evidence = (@($baseEv) + ('matched: ' + $Matches[0]) + $(if ($decShow) { 'decoded: ' + $decShow } else { @() })); Why = 'Hidden window, IEX, base64 decoding or web download inside a shell command line - typical of droppers.'; Fix = @("Stop-Process -Id $id -Force") })
        }
    }

    if ($CheckModules -and ($isHost -or $isRt -or $unsigned -or $badHit) -and -not ($inWin -and -not $isHost)) {
        try {
            $mods = @((Get-Process -Id $id -ErrorAction Stop).Modules | ForEach-Object { $_.ModuleName.ToLower() })
            $mh = @()
            if ($mods -contains 'vaultcli.dll') { $mh += 'vaultcli.dll (Credential Vault API)' }
            if ($mods -contains 'samlib.dll')   { $mh += 'samlib.dll (SAM account API)' }
            if ($isHost -and ($mods -contains 'dbghelp.dll' -or $mods -contains 'dbgcore.dll')) { $mh += 'dbghelp/dbgcore (process memory dump capable)' }
            if ($mh.Count -gt 0) { $secF.Add([pscustomobject]@{ Sev = 'Low'; Conf = 'heuristic'; Title = 'Sensitive modules loaded'; Name = $name; Id = $id; Evidence = (@($baseEv) + ('modules: ' + ($mh -join ', '))); Why = 'Loaded libraries that can read stored credentials or dump process memory (heuristic, not proof).'; Fix = @("(Get-Process -Id $id).Modules | Select-Object ModuleName,FileName") }) }
        } catch { }
    }
}

# ------------------------------- 5. Persistence ---------------------------
if ($CheckPersistence) {
    Write-Host '[5/5] Reviewing persistence (tasks, Run keys, services, Startup)...' -ForegroundColor DarkGray
    $since = $now.AddDays(-$PersistenceDays)
    $items = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
            $tgt = (@($t.Actions | ForEach-Object { ('' + $_.Execute + ' ' + $_.Arguments).Trim() }) -join ' ; ')
            $dt = $null; $tmp = [datetime]::MinValue; if ($t.Date -and [datetime]::TryParse([string]$t.Date, [ref]$tmp)) { $dt = $tmp }
            $tp = ($t.TaskPath -replace "'", "''"); $tn = ($t.TaskName -replace "'", "''")
            $items.Add([pscustomobject]@{ Kind = 'ScheduledTask'; Name = ($t.TaskPath + $t.TaskName); Target = $tgt; Date = $dt; Fix = "Disable-ScheduledTask -TaskPath '$tp' -TaskName '$tn'   # reversible; Unregister-ScheduledTask deletes it" })
        }
        if (-not $isAdmin) { $limits.Add('Scheduled tasks: tasks registered by other users/SYSTEM with restrictive ACLs may be invisible without admin.') }
    } catch { $limits.Add('Scheduled task check failed: ' + $_.Exception.Message) }

    foreach ($k in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')) {
        try {
            $key = Get-Item -LiteralPath $k -ErrorAction Stop
            foreach ($vn in $key.GetValueNames()) {
                if (-not $vn) { continue }
                $items.Add([pscustomobject]@{ Kind = 'RunKey'; Name = ($k + '\' + $vn); Target = [string]$key.GetValue($vn); Date = $null; Fix = "Remove-ItemProperty -LiteralPath '$k' -Name '$($vn -replace "'", "''")'   # export the key first if unsure" })
            }
        } catch { }
    }

    $svcNew = @{}
    try {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since } -ErrorAction Stop)) { $sn = [string]$e.Properties[0].Value; if ($sn -and -not $svcNew.ContainsKey($sn.ToLower())) { $svcNew[$sn.ToLower()] = $e.TimeCreated } }
    } catch { if ($_.Exception.Message -notmatch 'No events') { $limits.Add('Could not read System log (service installs, event 7045): ' + $_.Exception.Message) } }
    try {
        foreach ($sv in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $dt = $null; if ($svcNew.ContainsKey(([string]$sv.Name).ToLower())) { $dt = $svcNew[([string]$sv.Name).ToLower()] }
            $snq = ([string]$sv.Name -replace "'", "''")
            $items.Add([pscustomobject]@{ Kind = 'Service'; Name = ([string]$sv.Name + ' (' + $sv.State + ', ' + $sv.StartMode + ')'); Target = [string]$sv.PathName; Date = $dt; Fix = "Stop-Service -Name '$snq'; Set-Service -Name '$snq' -StartupType Disabled   # needs admin" })
        }
    } catch { $limits.Add('Service check failed: ' + $_.Exception.Message) }

    $wsh = $null; try { $wsh = New-Object -ComObject WScript.Shell } catch { }
    foreach ($sf in @((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'))) {
        if (-not (Test-Path -LiteralPath $sf)) { continue }
        foreach ($fi in @(Get-ChildItem -LiteralPath $sf -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            $tgt = $fi.FullName
            if ($fi.Extension -eq '.lnk' -and $wsh) { try { $lnk = $wsh.CreateShortcut($fi.FullName); $tgt = ('' + $lnk.TargetPath + ' ' + $lnk.Arguments).Trim() } catch { } }
            $fq = ($fi.FullName -replace "'", "''")
            $items.Add([pscustomobject]@{ Kind = 'StartupFolder'; Name = $fi.FullName; Target = $tgt; Date = $fi.LastWriteTime; Fix = "Rename-Item -LiteralPath '$fq' -NewName '$($fi.Name -replace "'", "''").disabled'   # reversible" })
        }
    }
    if ($wsh) { try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) } catch { } }

    foreach ($it in $items) {
        $tg = [string]$it.Target
        $isRecent = ($it.Date -and $it.Date -ge $since)
        $hBad  = ($tg -match ($badPathRx + '[^"|;]*?\.(exe|dll|scr|com|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|lnk|jar|py)\b'))
        $inPfT = ($tg -match '(?i)^"?[a-z]:\\program files( \(x86\))?\\')
        $hDown = ($tg -match $DownRx -or $tg -match '(?i)\s-e(c|n\w*)?\s+[A-Za-z0-9+/=]{20,}')
        $hHost = ($tg -match '(?i)\b(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?\b|\bcmd(\.exe)?"?\s+/[ck]\b' -or $tg -match '(?i)\.(ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd)\b')
        $hAi   = (($tg -match $AiRx -or $it.Name -match $AiRx) -and (-not $inPfT -or $isRecent))
        if ($it.Kind -eq 'Service' -and -not $hBad -and -not $hDown -and -not $hHost -and -not $hAi -and -not $isRecent) { continue }
        $sv = ''; $cf = 'heuristic'; $wy = ''
        if ($hBad) {
            $sv = 'Medium'; $cf = 'suspicious'; $wy = 'Starts something from a temp/Downloads/Public path - persistence that survives reboot from a user-writable location.'; if ($hDown -or $hHost) { $sv = 'High' }
        } elseif ($hDown) {
            $sv = 'Medium'; $cf = 'suspicious'; $wy = 'Uses an encoded/hidden/downloading shell command - typical of malicious persistence.'; if ($isRecent) { $sv = 'High' }
        } elseif ($hAi) {
            $sv = 'Low'; $wy = 'Points at an AI tool / agent - possibly left behind by an AI session; confirm you meant to keep it.'; if ($isRecent) { $sv = 'Medium' }
        } elseif ($hHost) {
            $sv = 'Low'; $wy = 'Launches a script or script host at startup/on a schedule - legitimate for admin scripts, but review it.'; if ($isRecent) { $sv = 'Medium' }
        } elseif ($isRecent) {
            $sv = 'Low'; $wy = "Created/modified in the last $PersistenceDays days - confirm you recognise it."
        }
        if (-not $sv) { continue }
        $tgShow = $tg; if ($tgShow.Length -gt $CmdLineMax) { $tgShow = $tgShow.Substring(0, $CmdLineMax) + '...' }
        $ev3 = @(('target: ' + $tgShow))
        if ($it.Date) { $ev3 += ('date: ' + $it.Date.ToString('yyyy-MM-dd HH:mm') + $(if ($isRecent) { '  (RECENT)' } else { '' })) } else { $ev3 += 'date: unknown (Windows does not expose a creation time for this item type)' }
        $secF.Add([pscustomobject]@{ Sev = $sv; Conf = $cf; Title = ('Persistence: ' + $it.Kind); Name = $it.Name; Id = '-'; Evidence = $ev3; Why = $wy; Fix = @($it.Fix) })
    }
}

# ------------------------------- Report -----------------------------------
foreach ($sf in $secF) { $sf | Add-Member -NotePropertyName Weight -NotePropertyValue ($sevRank[$sf.Sev] * 1000 + $confW[$sf.Conf]) -Force }
$resAll  = @($resF | Sort-Object -Property @{ Expression = 'Weight'; Descending = $true }, @{ Expression = 'Score'; Descending = $true })
$secAll  = @($secF | Where-Object { $sevRank[$_.Sev] -ge $minRank } | Sort-Object -Property @{ Expression = 'Weight'; Descending = $true }, @{ Expression = 'Name'; Descending = $false })
$resShow = @($resAll | Select-Object -First $TopResource)
$secShow = @($secAll | Select-Object -First $TopSecurity)

Write-Host ''
Write-Host ('RESOURCE FINDINGS  ({0} shown of {1}, worst first)' -f $resShow.Count, $resAll.Count) -ForegroundColor White
Write-Host ('-' * 78) -ForegroundColor DarkGray
if ($resShow.Count -eq 0) { Write-Host '  None. No process crossed the resource/orphan thresholds.' -ForegroundColor Green }
$i = 0
foreach ($fd in $resShow) {
    $i++
    $col = 'Cyan'; if ($fd.Sev -eq 'High') { $col = 'Red' } elseif ($fd.Sev -eq 'Medium') { $col = 'Yellow' }
    $tg = ''; if ($fd.Tags) { $tg = '  [' + $fd.Tags + ']' }
    Write-Host ('#{0} {1,-6} {2} (PID {3})  score {4}{5}' -f $i, $fd.Sev.ToUpper(), $fd.Name, $fd.Id, $fd.Score, $tg) -ForegroundColor $col
    Write-Host ('    Why : ' + $fd.Why)
    foreach ($e in $fd.Evidence) { Write-Host ('    Evid: ' + $e) -ForegroundColor Gray }
    foreach ($x in $fd.Fix) { Write-Host ('    Fix : ' + $x) -ForegroundColor Green }
}

Write-Host ''
Write-Host ('SECURITY FINDINGS  ({0} shown of {1}, worst first)' -f $secShow.Count, $secAll.Count) -ForegroundColor White
Write-Host ('-' * 78) -ForegroundColor DarkGray
if ($secShow.Count -eq 0) { Write-Host '  None at or above the selected severity.' -ForegroundColor Green }
$i = 0
foreach ($fd in $secShow) {
    $i++
    $col = 'Cyan'; if ($fd.Sev -eq 'High') { $col = 'Red' } elseif ($fd.Sev -eq 'Medium') { $col = 'Yellow' }
    $who = $fd.Name; if ($fd.Id -ne '-') { $who = "$($fd.Name) (PID $($fd.Id))" }
    Write-Host ('#{0} {1,-6} ({2}) {3} - {4}' -f $i, $fd.Sev.ToUpper(), $fd.Conf, $fd.Title, $who) -ForegroundColor $col
    Write-Host ('    Why : ' + $fd.Why)
    foreach ($e in $fd.Evidence) { Write-Host ('    Evid: ' + $e) -ForegroundColor Gray }
    foreach ($x in $fd.Fix) { Write-Host ('    Fix : ' + $x) -ForegroundColor Green }
}

if ($limits.Count -gt 0) {
    Write-Host ''
    Write-Host 'COVERAGE NOTES' -ForegroundColor White
    foreach ($l in $limits) { Write-Host ('  - ' + $l) -ForegroundColor DarkYellow }
}

$os = $null; try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { }
Write-Host ''
Write-Host 'SUMMARY' -ForegroundColor White
Write-Host ('-' * 78) -ForegroundColor DarkGray
if ($os) {
    $totGB = $os.TotalVisibleMemorySize / 1MB; $freeGB = $os.FreePhysicalMemory / 1MB
    $cTot = $os.TotalVirtualMemorySize / 1MB; $cUsed = ($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1MB
    Write-Host ('  RAM     : {0:N1} GB total | {1:N1} GB free | {2:N0}% used' -f $totGB, $freeGB, (100 * ($totGB - $freeGB) / $totGB))
    Write-Host ('  Commit  : {0:N1} GB of {1:N1} GB limit ({2:N0}%)' -f $cUsed, $cTot, (100 * $cUsed / $cTot))
    if ($topRate -gt 0) {
        $mins = ($os.FreeVirtualMemory / 1KB) / $topRate / 60
        Write-Host ('  Growth  : fastest grower {0} at {1:N1} MB/s -> at this rate the commit limit is hit in ~{2:N0} min' -f $topGrow, $topRate, $mins) -ForegroundColor $(if ($mins -lt 60) { 'Red' } elseif ($mins -lt 240) { 'Yellow' } else { 'Gray' })
    }
}
if ($winSec -gt 0) { Write-Host ('  Watch   : {0} samples over {1:N1} s | {2} process(es) started, {3} exited during the window' -f $samples.Count, $winSec, $wNew, $wGone) }
$cnt = @{ High = 0; Medium = 0; Low = 0 }; foreach ($x in (@($resAll) + @($secAll))) { $cnt[$x.Sev]++ }
Write-Host ('  Scanned : {0} processes ({1} in this scanner''s own ancestry skipped) in {2:N1} s' -f $procs.Count, $selfIds.Count, $sw.Elapsed.TotalSeconds)
Write-Host ('  Findings: {0} High | {1} Medium | {2} Low   (resource {3}, security {4})' -f $cnt.High, $cnt.Medium, $cnt.Low, $resAll.Count, $secAll.Count)
$topAll = @(@($resAll) + @($secAll) | Sort-Object -Property Weight -Descending | Select-Object -First 1)
if ($topAll.Count -gt 0) {
    $t = $topAll[0]; $who = $t.Name; if ($t.Id -ne '-') { $who = "$($t.Name) PID $($t.Id)" }
    Write-Host ('  LOOK AT : [{0}] {1} - {2}' -f $t.Sev.ToUpper(), $who, $t.Why) -ForegroundColor $(if ($t.Sev -eq 'High') { 'Red' } elseif ($t.Sev -eq 'Medium') { 'Yellow' } else { 'Cyan' })
    Write-Host ('            {0}' -f $t.Fix[-1]) -ForegroundColor Green
} else { Write-Host '  LOOK AT : nothing - the system looks clean by these checks.' -ForegroundColor Green }
Write-Host '  Nothing was stopped or changed. Every Fix line above is for YOU to run (or not).' -ForegroundColor DarkGray
if ($ReportPath) { try { Stop-Transcript | Out-Null } catch { }; Write-Host ('  Report written to: ' + (Resolve-Path -LiteralPath $ReportPath).Path) -ForegroundColor White }
if ($EmitResults) {
    foreach ($x in (@($resAll) + @($secAll))) {
        $st = $null; $cl = ''
        if ($x.Id -ne '-' -and $byId.ContainsKey([int]$x.Id)) { $st = $byId[[int]$x.Id].CreationDate; $cl = [string]$byId[[int]$x.Id].CommandLine }
        $x | Add-Member -NotePropertyName Start -NotePropertyValue $st -Force
        $x | Add-Member -NotePropertyName CommandLine -NotePropertyValue $cl -Force
        $x | Add-Member -NotePropertyName Children -NotePropertyValue $(if ($x.Id -ne '-') { [int]$kids[[int]$x.Id] } else { 0 }) -Force
    }
    $sum = [pscustomobject]@{ Elevated = $isAdmin; Scanned = $procs.Count; SelfSkipped = $selfIds.Count; Seconds = $sw.Elapsed.TotalSeconds; High = $cnt.High; Medium = $cnt.Medium; Low = $cnt.Low; RamTotalGB = 0; RamFreeGB = 0; CommitUsedGB = 0; CommitLimitGB = 0; TopGrow = $topGrow; TopRateMBps = $topRate; MinutesToLimit = -1; WatchSamples = $samples.Count; WatchSeconds = $winSec; Started = $wNew; Exited = $wGone; LookAt = $null }
    if ($os) { $sum.RamTotalGB = $totGB; $sum.RamFreeGB = $freeGB; $sum.CommitUsedGB = $cUsed; $sum.CommitLimitGB = $cTot; if ($topRate -gt 0) { $sum.MinutesToLimit = ($os.FreeVirtualMemory / 1KB) / $topRate / 60 } }
    if ($topAll.Count -gt 0) { $sum.LookAt = $topAll[0] }
    [pscustomobject]@{ PSTypeName = 'RogueScanResult'; Resource = @($resAll); Security = @($secAll); Limits = @($limits); Summary = $sum; Time = $now }
}
Write-Host ''

<#
.SYNOPSIS
    AI Rogue Process Detector - READ-ONLY scan (watch mode or one-shot) for processes that are
    starving or harming this machine: runaway / hung / leaking / orphaned
    processes (especially AI-agent leftovers: Claude Code tool shells, MCP
    servers, node/python agents, dev servers) plus security-relevant behaviour
    (temp-path images, bad signatures, unexpected network use, persistence,
    credential/clipboard heuristics).

.NOTES
    Author  : RichardEspiritu
    Version : 1.1 (2026-12-13)
    Runs on : Windows PowerShell 5.1 and PowerShell 7.x, admin optional.
    Footprint: none. No files, no temp, no transcript, no network calls,
    no reverse DNS. Only if $ReportPath is set is a transcript written there
    (full path printed at the end).

    Safety: the script never calls Stop-Process, Suspend, Set-*, Remove-*,
    Disable-* or anything that changes state. "Fix" lines are printed text.

.HOW IT SCORES (resource)
    Points per process, then High >= 50, Medium >= 25, Low >= 10.
      WS >= 8 GB +30 (>= 2 GB +10)          Commit >= 16 GB +30 (>= 4 GB +10)
      Commit >= 2x WS (leak shape) +10       Virtual >= 8 TB +20
      Avg CPU >= 90% of a core for 30+ min +35 (>= 50% +25)
      >= 2 h, >= 600 CPU-s, avg >= 15% core, < 1 MB written (hung/looping) +25
      Handles >= 50k +30 (>= 10k +15)        Threads >= 2000 +25 (>= 500 +10)
      Orphaned shell/runtime +15, and +15 more if it is an AI/agent process
      Claude Code tool shell alive >= 2 h +20, -EncodedCommand shell >= 2 h +10
      AI/agent + any resource hit +10        Orphan still listening +10
    Watch mode ($WatchMode = $true, default): the process table is sampled
    $WatchSamples times, $WatchIntervalSec apart, and compared per PID+start time:
      Commit growth >= 50 MB and >= 50 MB/s +35 (>= 5 MB/s +20, else +10)
      Grew in every interval (needs 3+ samples) +10
      Handles +500 in window +15             Threads +50 in window +15
      >= 90% of a core DURING the window (runtime 30+ min) +15
      Spawn churn: >= 20 children started+exited +30 (>= 6 +15)
    The summary projects minutes until the commit limit at the fastest
    grower's rate. Set $WatchMode = $false for the instant one-shot scan.
    Allowlisted apps (Claude desktop, WebView2, browsers, OS, Office, VS Code, Task Manager)
    need $AllowlistFactor (4x) the thresholds and skip orphan/AI/virtual rules.
    The archetype (stale Claude Code pwsh: 20 GB WS, 38 GB commit, 6 h,
    13,000 CPU-s, nothing written) scores ~200 -> High.

.HOW IT LABELS (security)
    confirmed  = objective fact (e.g. Authenticode HashMismatch).
    suspicious = strong pattern (temp-path image, untrusted signer, script
                 host with internet traffic, dropper-style command line,
                 persistence in temp paths / encoded commands).
    heuristic  = worth a look, not evidence (unsigned dev tool, credential
                 path in a command line, sensitive DLL loaded, AI-tool
                 persistence, new item in the last $PersistenceDays days).
    Processes under %SystemRoot% and signed apps in Program Files are not
    flagged for networking on their own.

.CAVEATS
    - Virtual size: Windows 11 Control Flow Guard reserves ~2-4 TB of address
      space in most 64-bit processes, so virtual size is only scored above
      $VirtHighTB. It is always shown in evidence.
    - Another process's environment block (e.g. CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT)
      cannot be read without native code; detection uses the command line,
      which for Claude Code tool shells contains that variable name.
    - "Output produced" is the process's own WriteTransferCount (all bytes it
      wrote), not a specific output file.
    - One-shot mode cannot prove a leak is GROWING; watch mode can. A short
      window shows a rate, not a trend: GC/caches can spike briefly, so use
      $WatchSamples = 4+ and $WatchIntervalSec = 15+ before acting on growth alone.
    - Watch mode only sees processes alive at each sample; very short-lived
      children between samples are missed (process-creation tracing needs admin).
    - Registry Run keys expose no timestamp in PowerShell; tasks use their
      registration date when the author set one; services use event 7045.

.EXAMPLE
    Paste the whole script into a PowerShell 5.1 or 7 console, or run:
        powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess.ps1
#>
