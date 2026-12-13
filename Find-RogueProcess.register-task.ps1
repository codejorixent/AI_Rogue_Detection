# ==========================================================================
#  Find-RogueProcess.register-task.ps1  -  schedule the AI Rogue Process Detector (CLI)
#  Author  : RichardEspiritu
#  Version : 1.0 (2026-12-13)
#  Registers two per-user scheduled tasks (no admin, no stored password) that run
#  Find-RogueProcess.scheduled.ps1 invisibly. Set $Mode below and run/paste.
#  Notes and the schedule rationale are at the bottom.
# ==========================================================================

# ------------------------------- Settings ---------------------------------
$Mode          = 'Install'   # Install | Status | Pause | Resume | Uninstall
$Folder        = 'C:\git\AI_Rogue_Detection'
$PulseName     = 'AIRogue-Pulse'
$DeepName      = 'AIRogue-Deep'
$PulseEvery    = 10          # minutes between pulse runs
$DeepAt        = '12:30'     # daily full scan time (local)
$DeepLogonDelay = 15         # minutes after logon for the logon full scan

# ------------------------------- Do it -------------------------------------
$runner = Join-Path $Folder 'Find-RogueProcess.scheduled.ps1'
$user   = "$env:USERDOMAIN\$env:USERNAME"

if ($Mode -eq 'Install') {
    if (-not (Test-Path -LiteralPath $runner)) { Write-Host "Runner not found: $runner" -ForegroundColor Red } else {
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited

        # Pulse: every N minutes, forever, while you are signed in. conhost --headless = no window flash, no focus steal.
        $pulseAction   = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument ('--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $runner + '" -Mode Pulse') -WorkingDirectory $Folder
        $start         = (Get-Date).Date.AddMinutes([math]::Ceiling(((Get-Date) - (Get-Date).Date).TotalMinutes / $PulseEvery) * $PulseEvery)
        $pulseTrigger  = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Minutes $PulseEvery)
        $pulseSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -Priority 7
        Register-ScheduledTask -TaskName $PulseName -Action $pulseAction -Trigger $pulseTrigger -Principal $principal -Settings $pulseSettings -Description "AI Rogue Process Detector - lightweight resource pulse every $PulseEvery min (read-only; toast only on Medium/High)." -Force | Out-Null

        # Deep: daily at $DeepAt, plus once after logon.
        $deepAction   = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument ('--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $runner + '" -Mode Deep') -WorkingDirectory $Folder
        $deepDaily    = New-ScheduledTaskTrigger -Daily -At $DeepAt
        $deepLogon    = New-ScheduledTaskTrigger -AtLogOn -User $user
        $deepLogon.Delay = 'PT' + $DeepLogonDelay + 'M'
        $deepSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -Priority 7
        Register-ScheduledTask -TaskName $DeepName -Action $deepAction -Trigger @($deepDaily, $deepLogon) -Principal $principal -Settings $deepSettings -Description "AI Rogue Process Detector - full scan daily at $DeepAt and $DeepLogonDelay min after logon (read-only; toast only on Medium/High)." -Force | Out-Null

        Write-Host "Registered $PulseName (every $PulseEvery min from $($start.ToString('HH:mm'))) and $DeepName (daily $DeepAt + logon+$DeepLogonDelay min)." -ForegroundColor Green
        $Mode = 'Status'
    }
}
if ($Mode -eq 'Pause') { @($PulseName, $DeepName) | ForEach-Object { Disable-ScheduledTask -TaskName $_ | Out-Null }; Write-Host 'Paused (tasks disabled). Set $Mode = ''Resume'' to turn them back on.' -ForegroundColor Yellow; $Mode = 'Status' }
if ($Mode -eq 'Resume') { @($PulseName, $DeepName) | ForEach-Object { Enable-ScheduledTask -TaskName $_ | Out-Null }; Write-Host 'Resumed.' -ForegroundColor Green; $Mode = 'Status' }
if ($Mode -eq 'Uninstall') { @($PulseName, $DeepName) | ForEach-Object { Unregister-ScheduledTask -TaskName $_ -Confirm:$false -ErrorAction SilentlyContinue }; Write-Host 'Both tasks removed. Nothing else was installed.' -ForegroundColor Green }
if ($Mode -eq 'Status') {
    @(foreach ($n in @($PulseName, $DeepName)) {
        $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
        if ($t) { $i = $t | Get-ScheduledTaskInfo; [pscustomobject]@{ Task = $n; State = $t.State; LastRun = $i.LastRunTime; NextRun = $i.NextRunTime; LastResult = ('0x{0:X}' -f $i.LastTaskResult) } } else { [pscustomobject]@{ Task = $n; State = 'not installed'; LastRun = $null; NextRun = $null; LastResult = '' } }
    }) | Format-Table -AutoSize
}

<#
.SYNOPSIS
    Registers / inspects / pauses / removes the two scheduled tasks for the AI Rogue Process Detector.

.NOTES
    Author : RichardEspiritu
    Runs as you (LogonType Interactive, RunLevel Limited): no admin, no stored password, and the
    tasks run only while you are signed in, which is also when toasts can reach you.
    Both tasks: below-normal priority (7), one instance at a time, allowed on battery, catch up
    after sleep (StartWhenAvailable), launched via conhost --headless so no console ever flashes.
    The runner is read-only. Its only file is %USERPROFILE%\AIRogueDetector\rogue-history.log (significant events, max ~2 MB).

.SCHEDULE RATIONALE
    Pulse every 10 min, 24x7 while signed in:
      - The runaway seen on 2026-12-13 grew ~24 MB/s (~1.4 GB/min). From the first detectable level
        (2 GB) to the commit limit (~35 GB free) is ~25 min, so a 10-min cadence sees it at least
        twice before harm, and the confirm stage adds a 45-s second look before alerting.
      - Not idle-only and not office-hours-only: agent leftovers grow while you work and overnight.
      - Cost: a quiet run is ~4 s wall / ~4.5 s CPU, mostly PowerShell start-up, at below-normal
        priority (~0.05% of this 14-core machine on average). The full 20-s scan and the 45-s confirm
        only run when the gate sees something near a threshold.
    Deep daily at 12:30 and 15 min after logon:
      - Signatures/network/persistence change rarely; once a day plus each logon (overnight changes,
        anything installed while you were away) is enough.
      - 12:30 keeps it away from the busy morning start-up; move $DeepAt if it clashes with a
        regular maintenance window of yours.
      - Cost: ~60-100 s wall / ~20-40 s CPU at below-normal priority.
    Pause during a sensitive maintenance window with $Mode = 'Pause', then 'Resume'.

.CAVEATS
    - Task Scheduler's "Last Run Result" shows the launcher's code (conhost), not the scan result.
      Alerts live in Action Center and in %USERPROFILE%\AIRogueDetector\rogue-history.log.
    - Not elevated, so the same coverage notes apply as an interactive non-admin scan.
#>
