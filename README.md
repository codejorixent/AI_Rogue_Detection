# AI Rogue Process Detector

A **read-only** Windows PowerShell tool that finds processes that are starving or harming your machine: runaway, hung, leaking or orphaned processes, especially ones left behind by AI agents and dev tooling (Claude Code tool shells, MCP servers, node/python agents, dev servers). It also flags security-relevant behaviour from any process.

It **never stops, suspends or changes anything**. It reports findings with evidence and prints the exact command you *could* run, so you make the decision.

```
RESOURCE FINDINGS  (1 shown of 1, worst first)
#1 HIGH   pwsh.exe (PID 3188)  score 100  [Claude-Code-shell]
    Why : commit GROWING +237 MB in 10 s (24.1 MB/s = ~84.8 GB/hour) (+4 more signal(s))
    Evid: WS 16.34 GB | private 16.40 GB | commit 16.40 GB (peak 17.00) | virtual 2,116 GB
    Evid: + commit grew in every one of 2 intervals: steady leak shape
    Fix : Stop-Process -Id 3188 -Force
...
  Growth  : fastest grower pwsh.exe PID 3188 at 24.1 MB/s -> at this rate the commit limit is hit in ~16 min
```

## Contents

| File | What it is |
|---|---|
| `Find-RogueProcess.ps1` | The scanner. A single script you can paste into a console, with one-shot and watch modes. |
| `Find-RogueProcess-GUI.ps1` | WinForms front end. Runs the scanner in the background and shows the results in sortable grids. |
| `Find-RogueProcess-GUI.Tests.ps1` | Pester 5 tests for the GUI's logic and a real scan. |
| `Find-RogueProcess.scheduled.ps1` | Unattended runner for Task Scheduler. Runs the CLI scanner and shows a Windows notification only when something needs you. |
| `Find-RogueProcess.register-task.ps1` | Installs, checks, pauses or removes the two scheduled tasks. |

## Safety model

- **Read-only.** No `Stop-Process`, `Suspend`, `Set-*`, `Remove-*` or `Disable-*` is ever executed. "Fix" lines are printed text only.
- **No footprint.** Writes no files, temp files, logs or transcripts, unless you set `$ReportPath` (scanner) or press **Save report...** (GUI). Either way, the full path is printed.
- **No outbound calls.** No reverse DNS, no reputation lookups, no telemetry. Your data stays on the machine.
- **Admin optional.** Checks that need elevation degrade gracefully, and the report lists what it could not see under **COVERAGE NOTES**.
- **Honest confidence.** Every security finding is labelled `confirmed`, `suspicious` or `heuristic`. Signed Microsoft or known-vendor processes are not accused without evidence.

## Requirements

- Windows 10 or 11
- Windows PowerShell 5.1 **or** PowerShell 7.x (both are tested)
- Optional: Pester 5 to run the tests

## Quick start

### Console scan

Run it as a file:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess.ps1
```

Or copy the whole script and paste it into any PowerShell console, including one on a remote server. Settings are plain variables at the top of the script, with no parameters.

### GUI

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess-GUI.ps1
```

`Find-RogueProcess.ps1` must be in the same folder. A watch scan starts automatically when the window opens.

## What it detects

### Resource / rogue / hung processes

Each process gets points. A total of 50 or more is **High**, 25 or more is **Medium**, and 10 or more is **Low**.

| Signal | Points |
|---|---|
| Working set >= 8 GB / >= 2 GB | +30 / +10 |
| Committed memory >= 16 GB / >= 4 GB | +30 / +10 |
| Commit >= 2x working set (leak shape) | +10 |
| Virtual address space >= 8 TB | +20 |
| Average CPU >= 90% / >= 50% of one core for 30+ minutes | +35 / +25 |
| Hung or looping: >= 2 h, >= 600 CPU-s, >= 15% of a core on average, < 1 MB written | +25 |
| Handles >= 50k / >= 10k | +30 / +15 |
| Threads >= 2000 / >= 500 | +25 / +10 |
| Orphaned shell or runtime (its launching session or ancestor is gone) | +15 |
| ...and it is an AI/agent process | +15 |
| Claude Code tool shell alive >= 2 h | +20 |
| `-EncodedCommand` shell alive >= 2 h | +10 |
| AI/agent process with any resource hit | +10 |
| Orphan still listening on a port | +10 |

**Watch mode**, the default, samples the process table several times and adds:

| Signal | Points |
|---|---|
| Commit growth >= 50 MB/s / >= 5 MB/s / any growth >= 50 MB | +35 / +20 / +10 |
| Commit grew in every interval (needs 3 or more samples) | +10 |
| Handles +500 or threads +50 during the window | +15 each |
| >= 90% of a core during the window | +15 |
| Spawn churn: >= 20 / >= 6 children started or exited under one parent | +30 / +15 |

The summary projects the **minutes until the system commit limit** at the fastest grower's current rate.

AI and agent processes are recognised by their command line, for example `CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT`, MCP servers, `npx`/`uvx`, vite/webpack/uvicorn dev servers, and decoded `-EncodedCommand` payloads. A process also counts if its parent is an agent such as Claude, Cursor or Codex.

**Allowlisted heavy apps** need 4x the normal limits and skip the orphan, AI and virtual-memory rules. These are the Claude desktop app and its WebView2 children, browsers, Windows itself (Memory Compression, dwm), Office, VS Code and Task Manager (its live graphs burn CPU while it writes almost nothing, which otherwise looks "hung").

### Security / harm signals

| Check | Example |
|---|---|
| Image location | Executables running from `%TEMP%`, Downloads, Public or `$Recycle.Bin` |
| Code signing | `HashMismatch` (confirmed), untrusted signer, or unsigned binaries in user-writable paths |
| Network | Outbound internet connections and non-loopback listeners, mapped to the owning PID |
| Persistence | Scheduled tasks, Run/RunOnce keys, services (including recent installs, event 7045) and Startup folder items that point at temp paths, encoded or hidden shells, scripts or AI tools |
| Sensitive access | Credential-dumping keywords, SSH keys, browser credential databases, DPAPI/vault, clipboard, screen-capture or keyboard-hook APIs, and loaded `vaultcli`/`samlib`/`dbghelp` libraries |

## Settings (scanner)

All settings are at the top of `Find-RogueProcess.ps1`. The most useful ones:

| Setting | Default | Purpose |
|---|---|---|
| `$WatchMode` | `$true` | `$false` for an instant one-shot scan |
| `$WatchSamples` / `$WatchIntervalSec` | `2` / `5` | Use 4 or more samples and 15 or more seconds before acting on growth alone |
| `$MinSeverity` | `Low` | Hide findings below this severity |
| `$CheckSignatures`, `$CheckNetwork`, `$CheckPersistence`, `$CheckModules` | `$true` | Turn off the slower checks |
| `$SigSkipWindowsDir` | `$true` | Skip Authenticode checks for `%SystemRoot%` images (slow catalog checks) |
| `$ReportPath` | `''` | Set a path to also write a transcript there |
| `$Allowlist` | see script | Heavy apps that need 4x the limits to be flagged |

## GUI

- **Scan (F5)** runs a one-shot scan. **Watch scan (F6)** samples as many times and as far apart as you choose. There are on/off switches for each check and a **Cancel** button.
- **Resource**, **Security** and **Coverage notes** tabs. Every column sorts; severity sorts High to Low. Rows are colour-coded, and there is a severity filter and a text search.
- A **detail pane** shows the reason, the evidence, the full command line and the suggested commands.
- The **status bar** shows RAM, committed memory, the fastest grower with minutes to the limit, and finding counts.
- **Copy suggested cmds**, **Copy report**, **Save report...**, and a right-click menu on every row.

### Guarded "Copy stop command"

The GUI never runs a stop. The button only copies a command to the clipboard, and only after it:

1. **Refuses** critical Windows and security processes (lsass, csrss, svchost, dwm, Defender and others), and the detector or anything that launched it.
2. **Re-checks** that the PID still belongs to the same process (same start time), so it never targets a reused PID.
3. Shows a **confirmation** with live memory use, the command line and a warning. **No** is the default button.

The copied command **checks the process name and start time again** when you run it, and refuses if either no longer matches:

```powershell
$p = Get-Process -Id 3188 -ErrorAction SilentlyContinue; ... elseif ([math]::Abs(($st - [datetime]'2026-12-13T19:48:10.1234560').TotalSeconds) -gt 1) { 'PID 3188 was reused by a different process - NOT stopped' } else { Stop-Process -Id 3188 -Force; ... }
```

**Copy stop tree...** does the same with `taskkill /T`, which also ends child processes.

## Scheduled monitoring

Two per-user scheduled tasks run the **CLI scanner** (never the GUI) in the background. They stay read-only and send a Windows notification only when something needs you.

| Task | When | What it does |
|---|---|---|
| `AIRogue-Pulse` | Every 10 minutes, while you are signed in | Resource checks only, in three stages (below) |
| `AIRogue-Deep` | Daily at 12:30, and 15 minutes after each logon | Full scan: signatures, network, persistence, loaded modules |

### Why this schedule

- **Every 10 minutes:** a runaway growing about 1.4 GB a minute takes about 25 minutes to get from 2 GB (the first level the scanner flags) to the commit limit. A 10-minute pulse sees it at least twice in that time. The pulse is not limited to idle time or office hours, because agent leftovers grow while you work and overnight.
- **Deep scan daily:** signatures, connections and startup items rarely change. Once a day plus each logon catches anything installed overnight or while you were away. If 12:30 clashes with a maintenance window, change `$DeepAt`.

### How a pulse works

1. **Quick check (about 0.1 s):** one snapshot of the process list. It goes on only if a process is close to a limit (memory, handles, threads or sustained CPU), a shell or runtime is orphaned, or RAM or committed memory is high. Most runs end here.
2. **Watch scan (20 s):** 3 samples, 10 s apart, covering growth, leaks, current CPU, orphans and AI-agent leftovers.
3. **Second look (45 s):** only if stage 2 found something worth an alert. An alert goes out only if both scans see the problem, so a short memory burst never alerts.

### When it notifies you

- A **Medium or High** resource finding
- Memory projected to run out **within 60 minutes**
- RAM at **92%** or more, or committed memory at **90%** or more
- Deep scan only: a Medium or High security finding rated **confirmed** or **suspicious**

Low and `heuristic` findings never notify. If the same alert is still in Action Center, a repeat updates it silently; a new or worse finding pops up.

### Cost (measured on a 14-core laptop, PowerShell 5.1)

| Run | Time | CPU used | Peak memory |
|---|---|---|---|
| Pulse, nothing near a limit (usual case) | about 4 s | about 4.5 s, mostly PowerShell start-up | small |
| Pulse that goes to the watch scan | about 29 s | about 8 s | about 140 MB |
| Pulse with the second look | about 80 s | about 8 s | about 170 MB |
| Deep scan | 70-100 s | 22-38 s | about 200 MB |

Every run uses below-normal priority, so your own work always wins. Only one run happens at a time, a missed run catches up after sleep, and runs launch through `conhost --headless`, so no window flashes or takes focus. On average this is about 0.05% of the CPU.

### Install, pause, remove

Run the register script yourself in a normal (non-admin) prompt. It needs no admin rights and stores no password; the tasks run as you, only while you are signed in.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess.register-task.ps1
```

To check, pause, resume or remove the tasks, set `$Mode` at the top of the script to `Status`, `Pause`, `Resume` or `Uninstall` and run it again. Use `Pause` during a sensitive maintenance window.

Try the runner by hand:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess.scheduled.ps1 -Mode Pulse -ShowResult
powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-RogueProcess.scheduled.ps1 -TestToast
```

### Runner settings

At the top of `Find-RogueProcess.scheduled.ps1`:

| Setting | Default | Purpose |
|---|---|---|
| `$HistoryPath` | `%USERPROFILE%\AIRogueDetector\rogue-history.log` | History of significant events (see below), on this laptop only. `''` turns it off. |
| `$HistoryMaxKB` / `$RepeatMinutes` | `1024` / `60` | Log roll-over size, and how often a still-present finding is re-logged |
| `$PulseSamples` / `$PulseInterval` | `3` / `10` | Watch scan sampling |
| `$ConfirmSamples` / `$ConfirmInterval` | `4` / `15` | Second-look sampling |
| `$Gate*` | see script | Quick-check levels, set just below the scanner's own warning levels |
| `$AlertMinutes`, `$AlertRamPct`, `$AlertCommitPct` | `60`, `92`, `90` | Memory alert levels |

Run directly, the runner exits with `0` (nothing to report), `10` (Medium alert), `20` (High alert) or `1` (error). Task Scheduler's **Last Run Result** always shows `0`, because the headless launcher does not pass the code through. Your notifications and the history log are the record.

### History log

`%USERPROFILE%\AIRogueDetector\rogue-history.log`, **on your laptop only**: outside the repo and outside OneDrive, so it is never committed or synced. The repo only has [`logs/rogue-history.template.log`](logs/rogue-history.template.log), which shows the format with made-up values. The log records **significant events only**; a quiet run writes nothing.

| Event | When it is written |
|---|---|
| `ALERT` | A confirmed Medium/High finding, the first time it is seen or when its severity rises |
| `ONGOING` | The same finding is still there, at most once every `$RepeatMinutes` (60) |
| `CLEARED` | An alerted finding is gone, with how long it lasted |
| `BURST` | The first scan saw Medium/High but the second look did not: a short spike |
| `DAILY` | One health baseline per deep scan: process count, findings by severity, top item, RAM and commit |
| `ERROR` | The scheduled scan failed, at most once every `$RepeatMinutes` |

One line per event, with `|` between the columns:

```text
# Time | Event | Severity | Mode | Subject | Detail | Origin | Memory | Key
2026-12-13 21:35:52 | ALERT   | MEDIUM | Pulse | pwsh.exe PID 3864 [Claude-Code-shell] | working set 2.2 GB ... | started 12-13 20:27; parents cmd.exe 10320 < claude.exe 13388 < ...; cmd pwsh.exe -NoProfile ... | RAM 51% commit 44% | r|3864|...
2026-12-13 21:36:18 | CLEARED | MEDIUM | Pulse | pwsh.exe PID 3864 [Claude-Code-shell] | gone after 62 min (first alert 12-13 20:31) |  | RAM 51% commit 44% | r|3864|...
```

**Origin** records the process start time, its parent chain and the start of its command line, so a finding can be traced back to the session or app that launched it even after the process has exited. Fields are capped in length. The file rolls over to `.1` at 1 MB, so it never takes more than about 2 MB.

To look for patterns:

```powershell
$h = Get-Content "$env:USERPROFILE\AIRogueDetector\rogue-history.log" | Where-Object { $_ -notlike '#*' } | ForEach-Object { $c = $_ -split ' \| '; [pscustomobject]@{ Time = [datetime]$c[0]; Event = $c[1].Trim(); Sev = $c[2].Trim(); Subject = $c[4]; Detail = $c[5]; Origin = $c[6] } }
$h | Group-Object Event | Select-Object Name, Count                                         # how often each event happens
$h | Where-Object Event -eq 'ALERT' | Group-Object { ($_.Subject -split ' ')[0] } | Sort-Object Count -Descending | Select-Object Name, Count   # repeat offenders
$h | Where-Object Event -in 'ALERT', 'BURST' | Group-Object { $_.Time.Hour } | Sort-Object { [int]$_.Name } | Select-Object Name, Count       # time of day
```

## Tests

```powershell
Invoke-Pester -Path .\Find-RogueProcess-GUI.Tests.ps1 -Output Detailed   # Pester 5, PowerShell 7
```

The tests cover the setting overrides, the protected-process refusals, the stop-command builder, grid filtering and a real scan. One test **runs the guarded stop against a throwaway `Start-Sleep` process**: it must refuse a wrong start time and a wrong name, and stop the right process.

Headless smoke test, which builds the whole form without showing it:

```powershell
$env:ROGUEGUI_NOSHOW = '1'; .\Find-RogueProcess-GUI.ps1; Remove-Item Env:\ROGUEGUI_NOSHOW
```

## Known limits

- **Virtual size:** Windows 11 Control Flow Guard reserves about 2-4 TB of address space in most 64-bit processes, so virtual size is only scored above 8 TB. It is always shown in the evidence.
- **Environment variables:** another process's environment block cannot be read without native code, so Claude Code shells are detected from their command line.
- **"Output produced"** means the bytes the process wrote (`WriteTransferCount`), not a specific output file.
- **Short watch windows** measure a rate, not a trend. Garbage collection and caches can spike briefly.
- **Short-lived children** that start and exit between watch samples are not seen. Process-creation tracing needs admin.
- **Timestamps:** Run keys expose no timestamp. Scheduled tasks use their registration date when the author set one.
- **Without admin**, command lines of SYSTEM and other users' processes may be hidden. The report says how many.

## Author

RichardEspiritu
