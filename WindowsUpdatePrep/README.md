# Windows Server update prep

`Prep-WindowsServerUpdates.ps1` **v1.0.1** prepares Windows Server **2016, 2019, 2022, and 2025** for normal patching. It is ScreenConnect and `sc-batch` friendly: live `PHASE:` lines, a full log under `%ProgramData%\WindowsUpdatePrep\Logs\` (last 30 kept), and a final machine-readable `RESULT:` line. When `sc-batch` sets `-ProgressUrl` / `-ProgressToken` (or `SC_BATCH_PROGRESS_URL` / `SC_BATCH_PROGRESS_TOKEN`), each phase also POSTs a best-effort JSON callback. The token is never logged.

Default apply does **not** reboot. `-Reboot` restarts only when that switch is present. `-CheckOnly` audits and changes nothing.

## Why this exists

Windows Server 2016 (`14393`) cumulative updates are often slow and fail with `wuauserv` / COM `0x80080005`, Express stalls, stale download caches, and a missing Servicing Stack Update. This script runs the 2016 workarounds only on that build. Newer servers get a lighter health and hygiene pass.

## OS-aware behavior

| Build | Product | Prep |
| --- | --- | --- |
| 14393 | Server 2016 | Full: SSU first (KB5134638 / CBS `Package_for_ServicingStack` rev), stuck `wuauserv`/`bits`/`cryptsvc`/`TrustedInstaller` reset, `SoftwareDistribution\Download` and `Catroot2` reset when wedged or oversized, TiWorker CPU sample, WinSxS cleanup when recommended, WSUS Express stall note |
| 17763 | Server 2019 | Light: disk, reboot flags, service/COM health, SSU only on older stacks (KB5005112 / stack >= 10.0.17763.2108, for example 17763.737), WinSxS cleanup only if bloated or `-CleanupWinSxS` |
| 20348 | Server 2022 | Light: same fast checks. No 2016 cache/SSU workarounds |
| 26100 | Server 2025 | Light: same fast checks. No 2016 cache/SSU workarounds |

Other builds exit `2` (`UNSUPPORTED`) and change nothing.

SSU install tries `wusa` first. If `wuauserv`/`wusa` returns `0x80080005` or hangs, the script falls back to 64-bit `DISM /Online /Add-Package`.

## Parameters

| Switch | Meaning |
| --- | --- |
| `-CheckOnly` | Audit / preflight only |
| `-Reboot` | Restart when a reboot is pending or this run staged one |
| `-CleanupWinSxS` | Force `DISM /Online /Cleanup-Image /StartComponentCleanup` |
| `-StageMsu` | Pre-stage verified `.msu` files under `%ProgramData%\WindowsUpdatePrep\Staging` |
| `-ResetWuCache` | Force Download / Catroot2 reset even when not wedged or oversized |
| `-HttpTimeoutSec` | Catalog / HTTP timeout (default 60) |
| `-DownloadTimeoutSec` | Per-package download timeout (default 1800) |
| `-ProgressUrl` | Optional sc-batch callback URL. Falls back to `SC_BATCH_PROGRESS_URL`. Query strings are stripped |
| `-ProgressToken` | Optional sc-batch bearer token. Falls back to `SC_BATCH_PROGRESS_TOKEN`. Never logged |
| `-NoExit` | Keep the host open (Backstage) |
| `-Exit` | Exit with a status code (Commands / sc-batch) |

When both progress URL and token are set, each `Write-WupPhase` call POSTs `{"phase":"...","message":"..."}` with `Authorization: Bearer <token>` and a 5 second timeout. Callback failures are swallowed and never interrupt prep.

`-StageMsu` checks Authenticode (Valid, Microsoft signer), SHA1 from the Catalog file name, and download size. Invalid or corrupt cached files are discarded.

WinSxS cleanup never runs blindly on every apply. It runs when `AnalyzeComponentStore` reports cleanup recommended / reclaimable packages, or when `-CleanupWinSxS` is set.

Temp hygiene removes only known `WindowsUpdatePrep-` / `wup-stage-` / `wu-com-probe-` leftovers. Large `C:\Windows\Temp` update files are reported, not deleted.

## Reboot and verification

`-Reboot` starts `shutdown.exe /r /t 10 /f` with `Invoke-CimMethod -ClassName Win32_Process -MethodName Create` and looks for System Event ID `1074`.

Uptime uses `GetTickCount64` (tick count), not only `LastBootUpTime`. After a recent boot the script prefers CBS registry state and the Setup / servicing event log, then `Get-HotFix`.

Idle `TiWorker.exe` after packages are staged (reboot pending, near-zero CPU over a short sample) is reported as idle-waiting, not as active servicing.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Ready / check OK |
| 3 | Reboot needed |
| 2 | Attention or unsupported build |
| 1 | Error (not elevated, critical disk, SSU install failed) |

## PowerShell

Elevated PowerShell on the server:

```powershell
.\Prep-WindowsServerUpdates.ps1 -CheckOnly
.\Prep-WindowsServerUpdates.ps1
.\Prep-WindowsServerUpdates.ps1 -CleanupWinSxS -StageMsu
```

## ScreenConnect

Use the paste blocks in [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1), or ScToolLauncher (**Updates** / **Windows Update** / Windows Server update prep). Bootstrap is DownloadFile into `%ProgramData%\WindowsUpdatePrep`, then 64-bit `powershell.exe -File`. Prefer elevated. Full prep on Server 2016 can take a long time when WinSxS cleanup or SSU install runs; use Backstage or a long Commands timeout.

## Tests

```text
python -m pytest linux/tests/test_windowsupdateprep_ascii.py
pwsh -Command "Invoke-Pester -Path WindowsUpdatePrep/tests"
```
