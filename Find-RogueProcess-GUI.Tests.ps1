# Pester 5 tests for Find-RogueProcess-GUI.ps1 (pure functions + the real scan path, no window).
# Author: RichardEspiritu
# Run: Invoke-Pester -Path .\Find-RogueProcess-GUI.Tests.ps1 -Output Detailed

BeforeAll {
    $env:ROGUEGUI_NOLAUNCH = '1'
    try { . (Join-Path $PSScriptRoot 'Find-RogueProcess-GUI.ps1') } finally { Remove-Item Env:\ROGUEGUI_NOLAUNCH -ErrorAction SilentlyContinue }
    $Scanner = Join-Path $PSScriptRoot 'Find-RogueProcess.ps1'
}

Describe 'Get-RogueScannerText' {
    It 'rewrites setting lines and keeps the script parseable' {
        $t = Get-RogueScannerText -Path $Scanner -Overrides (Get-RogueScanOverrides -Watch $false -Samples 3 -IntervalSec 7)
        $t | Should -Match '(?m)^\$WatchMode\s*=\s*\$false'
        $t | Should -Match '(?m)^\$EmitResults\s*=\s*\$true'
        $t | Should -Match '(?m)^\$WatchSamples\s*=\s*3'
        $t | Should -Match "(?m)^\`$ReportPath\s*=\s*''"
        $tok = $null; $err = $null
        [void][Management.Automation.Language.Parser]::ParseInput($t, [ref]$tok, [ref]$err)
        $err.Count | Should -Be 0
    }
    It 'throws on a setting the scanner does not have' {
        { Get-RogueScannerText -Path $Scanner -Overrides @{ NoSuchSetting = 1 } } | Should -Throw '*versions do not match*'
    }
}

Describe 'Test-RogueProtectedProcess' {
    It 'refuses critical processes, the kernel and the detector itself' {
        Test-RogueProtectedProcess -Name 'lsass.exe' -Id 900 | Should -Not -BeNullOrEmpty
        Test-RogueProtectedProcess -Name 'csrss.exe' -Id 700 | Should -Not -BeNullOrEmpty
        Test-RogueProtectedProcess -Name 'System' -Id 4 | Should -Not -BeNullOrEmpty
        Test-RogueProtectedProcess -Name 'pwsh.exe' -Id 1234 -SelfIds @{ 1234 = $true } | Should -Not -BeNullOrEmpty
    }
    It 'allows an ordinary process' {
        Test-RogueProtectedProcess -Name 'pwsh.exe' -Id 1234 -SelfIds @{} | Should -Be ''
    }
}

Describe 'New-RogueKillCommand' {
    It 'builds a parseable guarded command with name and start-time checks' {
        $c = New-RogueKillCommand -Id 3188 -Name 'pwsh.exe' -Start ([datetime]'2026-12-13T19:48:10')
        $c | Should -Match 'Get-Process -Id 3188'
        $c | Should -Match "ProcessName -ne 'pwsh'"
        $c | Should -Match "2026-12-13T19:48:10"
        $c | Should -Match 'Stop-Process -Id 3188 -Force'
        $tok = $null; $err = $null
        [void][Management.Automation.Language.Parser]::ParseInput($c, [ref]$tok, [ref]$err)
        $err.Count | Should -Be 0
    }
    It 'uses taskkill /T for a tree stop' {
        New-RogueKillCommand -Id 42 -Name 'node.exe' -Start (Get-Date) -Tree $true | Should -Match 'taskkill.exe /PID 42 /T /F'
    }
    It 'refuses a reused PID and stops the right one (live test on a throwaway sleeper)' {
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 120' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 800
            $real = (Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)").CreationDate
            $wrong = New-RogueKillCommand -Id $p.Id -Name 'powershell.exe' -Start $real.AddMinutes(-5)
            (Invoke-Expression ($wrong -split "`r`n")[1]) | Should -Match 'reused'
            (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) | Should -Not -BeNullOrEmpty
            $badName = New-RogueKillCommand -Id $p.Id -Name 'notepad.exe' -Start $real
            (Invoke-Expression ($badName -split "`r`n")[1]) | Should -Match 'NOT stopped'
            $right = New-RogueKillCommand -Id $p.Id -Name 'powershell.exe' -Start $real
            (Invoke-Expression ($right -split "`r`n")[1]) | Should -Match 'Stopped'
            Start-Sleep -Milliseconds 500
            (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
        } finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Grid data' {
    BeforeAll {
        $res = @([pscustomobject]@{ Sev = 'High'; Score = 100; Name = 'pwsh.exe'; Id = 3188; Tags = 'Claude-Code-shell'; Why = 'commit GROWING'; Evidence = @('e1'); Fix = @('Stop-Process -Id 3188 -Force') })
        $sec = @([pscustomobject]@{ Sev = 'Low'; Conf = 'heuristic'; Title = 'Persistence: RunKey'; Name = "HKLM:\x\it's [odd]"; Id = '-'; Why = 'w'; Evidence = @('t'); Fix = @('f') })
    }
    It 'maps findings to typed tables (PID null for non-process rows)' {
        $r = ConvertTo-RogueTable -Findings $res -Kind 'Resource'
        $r.Rows.Count | Should -Be 1
        $r.Rows[0]['SevRank'] | Should -Be 3
        $s = ConvertTo-RogueTable -Findings $sec -Kind 'Security'
        $s.Rows[0]['PID'] | Should -Be ([DBNull]::Value)
    }
    It 'builds a row filter that survives quotes and brackets' {
        $s = ConvertTo-RogueTable -Findings $sec -Kind 'Security'
        $dv = New-Object System.Data.DataView($s)
        $dv.RowFilter = ConvertTo-RogueRowFilter -MinRank 1 -Text "it's [odd]" -Columns @('Target', 'Why')
        $dv.Count | Should -Be 1
        $dv.RowFilter = ConvertTo-RogueRowFilter -MinRank 2 -Columns @('Target')
        $dv.Count | Should -Be 0
    }
    It 'formats the detail pane with why, evidence and not-run commands' {
        $t = Format-RogueDetail -F $res[0] -Kind 'Resource'
        $t | Should -Match 'Why     : commit GROWING'
        $t | Should -Match 'NOT run by this tool'
    }
}

Describe 'Real scan through the GUI path' {
    It 'returns a RogueScanResult with a summary and no scanner errors' {
        $ov = Get-RogueScanOverrides -Watch $false -Signatures $false -Persistence $false -Modules $false
        $done = Invoke-RogueScanSync -Overrides $ov -ScannerPath $Scanner
        $done.Errors.Count | Should -Be 0
        $done.Result | Should -Not -BeNullOrEmpty
        $done.Result.Summary.Scanned | Should -BeGreaterThan 50
        $done.Result.Summary.RamTotalGB | Should -BeGreaterThan 0
        (Format-RogueReport -Result $done.Result) | Should -Match 'Nothing was stopped or changed'
    }
}
