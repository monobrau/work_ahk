# NemesIIS check

To patch, see [NemesIIS repair](#nemesiis-repair).

Read-only check of a Windows IIS server for NemesIIS (CVE-2026-142748) indicators of compromise. The script changes nothing on the server. It writes a CSV of every result to `C:\Users\Public\NemesIIS-Check` (`-ReportFolder`).

| Status | Meaning |
| --- | --- |
| `NO_EVIDENCE_FOUND` | Nothing found (replaces bare `CLEAN`). Telemetry gaps are listed when present — machine-key theft can leave no process trail |
| `REVIEW` | Something was found that a person should look at. Not proof of compromise |
| `INCOMPLETE` | Nothing found, but a data source was missing (log off, rolled over, Defender not installed), so the check cannot vouch for the server |

Exit `0` when every check is clean. Exit `1` when something needs review. Exit `2` when nothing was found but a check was incomplete.

Run it elevated. A run that is not elevated stops with exit `2`. 32-bit PowerShell (common under ScreenConnect) restarts the check in 64-bit PowerShell. See `Get-Help .\Check-NemesIIS.ps1 -Full` for `-Since`, `-DeploymentWindow`, `-AllowedDefenderExclusions`, and the URI length options.

The last check reports whether the CVE-2026-142748 .NET Framework update is installed, including **`System.Web.dll` file-version verification** (Framework / Framework64 / GAC) rather than KB history alone. A missing or disagreeing update counts as `REVIEW` / `NEEDS_REVIEW`. Patch it with [DotNetUpdate](../DotNetUpdate). The fix table matches the one in `Update-DotNetRuntimes.ps1`; update both together.

The summary also surfaces **CVE-2026-145705 (`iis2bleed`)** (HTTP/2 request smuggling / machineKey leak; covered by the Dec 8/10 cumulative update; Server 2016 not affected) and related HTTP/2+3 registry settings.

The "Event logs not cleared" check matches only `Microsoft-Windows-Eventlog` Security 1102 and System 104. Other System Event ID 104 writers (for example `Application Management Group Policy` failing to remove software) are ignored and do **not** count as a cleared log.

## PowerShell

Elevated PowerShell on the server. The window stays open:

```powershell
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/.
# DownloadFile + -File (not DownloadString/iex) so 32-bit ScreenConnect PowerShell is not blocked as Trojan:Win32/Commando.B!ml.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Check-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Check-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -NoExit
```

## ScreenConnect

```powershell
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Check-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Check-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Exit
```

Or use ScToolLauncher (**Forensics** → NemesIIS compromise check). The launcher downloads the script from GitHub `main`.

## ConnectWise Automate

See [AUTOMATE.md](AUTOMATE.md) and [Automate-Commands.ps1](Automate-Commands.ps1) for Execute Script (PowerShell) bootstrap blocks, `@ExtraSwitches@` / `@GitHubRef@` variables, RESULT/exit-code branching, and EDF/ticket guidance. Same DownloadFile + 64-bit `-File` pattern as ScreenConnect; never `DownloadString | iex`.

## Credit

Written by JV.

# NemesIIS repair

`Repair-NemesIIS.ps1` **v1.3.14** installs both NemesIIS fixes on any Windows PC or server, with or without IIS. Live-tested on Windows Server **2016, 2019, 2022, and 2025** IIS test VMs (December 11–12, 2026); see [Live Verification Matrix](#live-verification-matrix-v136). Suite **v1.3.14** keeps ConnectWise Automate bootstrap/docs (`AUTOMATE.md`), the ScreenConnect DownloadFile + 64-bit `-File` pattern, `%ProgramData%\NemesIIS-Repair\last-result.json`, and a final `RESULT:` line for truncated RMM output capture. **v1.3.14** filters the "Event logs not cleared" check to the `Microsoft-Windows-Eventlog` provider so unrelated System Event ID 104 entries cannot trigger `ISOLATE AND REBUILD`, and adds Server 2016 patch-window helpers (High Performance power plan, SSU-then-latest-LCU ordering, opt-in `-PauseDefenderDuringPatch`). **v1.3.13** stops `Write-NrPhase` from writing `PHASE:` lines onto the pipeline, so GitHub downloads of `Check-NemesIIS.ps1` and `DotNetUpdate/Update-DotNetRuntimes.ps1` parse cleanly. **v1.3.12** hardens hands-off runs on Server 2016-2025 after production patching of `ERPWEB` and `HIJUMP`: DISM fallback when `wuauserv`/`wusa` fails or stalls, cached `.msu` Authenticode/SHA1 revalidation, HTTP timeouts, CIM reboot, CBS/Setup post-reboot checks, compromise-gate false-positive fixes, and `PHASE:` progress lines. **v1.3.11** never installs Windows feature updates / OS version upgrades from the Windows Update path (falls through to the Microsoft Update Catalog), and skips `-InterimMitigate` / ASP.NET key steps on machines without IIS (W3SVC).

1. The 2026-12-10 out-of-band Windows update for **CVE-2026-105519** (IIS access-restriction bypass, exploited). It counts as installed when the build is at the patched UBR, the KB or its Hotpatch KB is installed, or a later month's cumulative update is installed. Install order: Windows Update first (cumulative / security / exact-KB offers only -- never feature updates, enablement packages, or OS version upgrades such as "Windows 11, version 26H2"), then the Microsoft Update Catalog (`wusa`, with a 64-bit `DISM /Online /Add-Package` fallback when `wuauserv`/`wusa` fails, times out, or returns COM `0x80080005`). Cached or freshly downloaded `.msu` files are checked for size, Catalog SHA1, and Microsoft Authenticode; invalid cache is discarded and re-downloaded.
2. The 2026-12-08 .NET Framework update for **CVE-2026-142748**, through [DotNetUpdate](../DotNetUpdate) `-FrameworkOnly`. .NET 6+ and the IIS hosting bundle are not touched, so IIS is not restarted. Patch status is confirmed from **`System.Web.dll` file versions** as well as KB/WU history; mismatches report `NEEDS_REVIEW` unless a reboot is already pending (then `ResultCode=3` / `PendingRestart`, because the on-disk DLL stays pre-reboot until restart). Stale `w3wp.exe` processes that started before the DLL's `LastWriteTime` are flagged for restart/recycle.

| Windows | Out-of-band KB | Patched build | SSU prerequisite (when needed) |
| --- | --- | --- | --- |
| Server 2025 | 5143580 (Hotpatch 5143588) | 26100.34034 | — |
| Server 2022 | 5143584 | 20348.6019 | — |
| Server 2019, Windows 10 1809 | 5143582 | 17763.9625 | KB5005112 / CBS stack >= 10.0.17763.2108 (avoids `0x80240017` on older 17763.737 stacks) |
| Server 2016, Windows 10 1607 | 5143581 | 14393.9784 | KB5134638 (Dec 2026 SSU; also July 2025 CU KB5062560 / UBR 8246+ for some standalone installs) |
| Windows 11 24H2, 25H2, 26H2 | 5143579 (Hotpatch 5143587) | 26100/26200/26300.10251 | — |
| Windows 11 26H1 | 5143578 | 28000.3782 | — |
| Windows 10 21H2, 22H2 | 5143583 | 19044/19045.7943 | — |

SSU prerequisite checks are **OS-scoped**: Server 2016 SSU messages only appear on build 14393; Server 2019 SSU messages only on build 17763. Newer LCUs that already bundle a current-enough servicing stack are detected via CBS `Package_for_ServicingStack` revision (and `Get-HotFix`), so the SSU is not reinstalled unnecessarily.

Server 2012 / 2012 R2 have no Microsoft fix for either CVE (only third-party 0patch micropatches). The script reports them and changes nothing. Windows 11 23H2 is not in the out-of-band list either.

Both fixes take effect only after a restart. Without `-Reboot` the script never restarts (exit `3` when a restart is still needed). With `-Reboot` it restarts only a public-facing IIS machine (server or workstation) that needs a restart; everything else is patched and left for its normal restart. Public-facing means an IIS log written in the last 7 days has a request from a public IP address. Behind a reverse proxy or load balancer the logs only show private addresses, so pass `-PublicFacing` (or `-Internal`) to skip the log check. The restart is the whole computer, scheduled within a random window; `shutdown /a` cancels it.

**Follow-up `-Reboot`:** If an earlier `Repair-NemesIIS` run (without `-Reboot`) staged a reboot-requiring patch, it writes `%ProgramData%\NemesIIS-Repair\pending-reboot.json` (boot time + KBs). A later run with `-Reboot` on the same boot recognizes that marker and may schedule the restart. Unrelated pre-existing pending restarts (no marker) are still refused ("not caused by this script"). After reboot, the marker is cleared when its recorded `LastBootUpTime` is older than the current OS boot (including during `-CheckOnly`; delete failures are logged and never fail the run).

**Idle `TiWorker` (v1.3.6):** On Server 2019, `TiWorker.exe` can remain resident and nearly idle after packages are staged and CBS/WU already report reboot pending. Step 4 no longer waits the full 20 minutes / refuses `-Reboot` for that case. Active installers (`wusa`, `dism`, `msiexec`, `pkgmgr`) or a `TiWorker` that is still burning CPU still block reboot.

**Pre-reboot summary (v1.3.6):** When DotNetUpdate returns `PendingRestart` (`ResultCode=3`) or a staged update has reboot pending, SUMMARY / `RESULT` report `PendingRestart` for `.NET` / `System.Web.dll` instead of contradicting with `NEEDS_REVIEW` while the on-disk DLL is still the pre-reboot copy. Genuine post-reboot disagreements still report `NEEDS_REVIEW`.

**`-CheckOnly` SUMMARY:** missing OOB patches print `Missing` (not `Failed`); missing .NET CVE-2026-142748 prints `Missing` / needs update (not `No fix for this Windows` when a fix exists). When the Dec 8/10 OOB is already staged (`PendingRestart`), CVE-2026-145705 (`iis2bleed`) reports staged / pending restart rather than "NOT confirmed patched".

### Evidence, IOCs, and `ISOLATE AND REBUILD`

On IIS hosts the compromise check runs **before** patching or rebooting. High-signal forensic artifacts are auto-preserved under `%ProgramData%\NemesIIS-Repair\Evidence-<host>-<time>` when indicators hit (and always when `-SaveEvidence` is set): matching `.compiled` / `App_Web_*.dll` from Temporary ASP.NET Files, plus IIS and HTTPERR log excerpts. Only Administrators and SYSTEM can read the folder.

`-SaveEvidence` still forces a full snapshot first (processes with command lines, connections, sessions, services, tasks, DNS cache, local admins, `applicationHost.config`, Security/System/Application/PowerShell event logs, and a [compromise check](#nemesiis-check) report). `-CheckOnly` reports without installing or restarting.

If **high-confidence NemesIIS compromise indicators** are found (`markerHits > 0`, `svc_iis*` accounts, compiled ASP.NET markers, NemesIIS file/persistence IOCs, suspicious `w3wp.exe` children, IIS/HTTPERR exploit patterns, unexpected IIS native modules, or cleared event logs), automatic reboot and key rotation are **skipped** and the script prints an explicit **`ISOLATE AND REBUILD`** warning: patching does not invalidate stolen keys, and key rotation does not remove webshells or persistence. A generic Check `REVIEW` (for example a new service or an MSI in `Windows\Temp`) logs a `[WARN]` pointing at the CSV and does **not** block reboot or key rotation.

v1.3.12 does **not** treat these as strong IOCs: Microsoft-signed IIS Application Request Routing (`requestRouter.dll` under `Program Files\IIS`), and RFC1918 / internal scanner long-path hits (for example Qualys from `192.168.1.1`). After a human has triaged and cleared a strong alert, pass `-ForceRemediate` or `-IgnoreCompromiseGate` to allow reboot and key rotation.

The "Event logs not cleared" check matches only `Microsoft-Windows-Eventlog` Security 1102 and System 104. Other System Event ID 104 writers (for example `Application Management Group Policy` failing to remove software) are ignored and do **not** count as a cleared log.

### Server 2016 patch-window fast path (v1.3.14)

On build 14393, Repair switches the active power scheme to High Performance (`8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c`) for the install and always restores the original scheme in a `finally` block. `powercfg` failures are logged and never fail the patch.

Install order is latest SSU first, then the latest LCU. An older/superseded LCU is never queued after a newer LCU (for example `KB5134786` after `KB5143581`).

When `wusa.exe` fails with a Windows Update service error such as `0x80080005` (`CO_E_SERVER_EXEC_FAILURE`), Repair extracts the Catalog `.msu` with `expand.exe` and installs the `.cab` with `dism.exe /Online /Add-Package /NoRestart /Quiet`.

**`-PauseDefenderDuringPatch`** is opt-in and off by default. Pausing Defender real-time monitoring on every unattended run would surprise SOC tooling, trip Tamper Protection, and is a no-op on SentinelOne/other-EDR hosts. When the switch is set on Server 2016, Repair pauses Defender only if it is the active AV and Tamper Protection allows it, then always re-enables it in `finally`. Failures never fail the patch.

`-SkipForensics` (alias `-UpdateAndRotateOnly`) skips the compromise check, IIS log hunting, and `-SaveEvidence` snapshot so sc-batch can run fast status scans and patch / key-rotation remediations.

Exit `0` patched (restart scheduled or not needed), `3` patched but a restart is still needed, `2` a fix is missing or not published for this Windows version, `1` error or not elevated.

Each run ends with a single machine-readable **`RESULT: ...`** summary line for ScreenConnect / RMM parsing.

**Logs:** Each run writes a full log to `C:\ProgramData\NemesIIS-Repair\Logs\NemesIIS-Repair-<COMPUTERNAME>-<yyyyMMdd-HHmmss>.log` (or `NemesIIS-Check-<COMPUTERNAME>-<yyyyMMdd-HHmmss>.log` for the check). The last 30 logs are kept. ScreenConnect cuts command output at ~5000 characters, so the log path is printed early and again in the final summary.

### ASP.NET machineKey / AutoGenKeys

If a server may have been compromised, patching does not remove what an attacker left behind. Microsoft advises rotating ASP.NET machine keys. `Repair-NemesIIS.ps1` can audit and optionally rotate them without ever printing raw key material (path, type, algorithms, and a short SHA-256 fingerprint only). Rotation is refused while either patch is missing or `PendingRestart`, while a reboot is pending (CBS `RebootPending` / WU `RebootRequired`), or while a stale `w3wp.exe` still holds the old `System.Web.dll` in memory — reboot first, then use `-RotateAspKeysOnly`.

| Mode | Switches | Behavior |
| --- | --- | --- |
| Read-only audit | `-AuditAspKeys` (also automatic with `-CheckOnly` when IIS is present) | Scans `HKU\<SID>\Software\Microsoft\ASP.NET\*\AutoGenKeys` and static `<machineKey>` entries in 32/64-bit .NET `machine.config` / root `web.config`, IIS `applicationHost.config`, and site/app `web.config` files |
| Rotate with repair | `-RotateAspKeys` | After **both** NemesIIS patches are confirmed installed, backs up then clears AutoGenKeys **values** (keeps the ACL-protected subkey so ASP.NET can persist new keys) and regenerates static hex keys. App pools are recycled afterward |
| Keys only | `-AspKeysOnly` with `-AuditAspKeys` and/or `-RotateAspKeys` (or `-AuditAspKeysOnly` / `-RotateAspKeysOnly`) | Skips Windows Update / .NET **install** and reboot scheduling; still detects OOB/KB/UBR + System.Web status. `-AuditAspKeysOnly` works on unpatched hosts and reports patch/reboot status. `-RotateAspKeysOnly` refuses (exit `2` missing, `3` PendingRestart/reboot pending) until patches are Active and no reboot is pending; after a successful rotation, recycles IIS app pools |
| Explicit → AutoGen | `-ConvertExplicitKeysToAutoGen` | Opt-in, **single-server IIS only** (refused on farms / Exchange / SharePoint). Converts explicit `web.config` `<machineKey>` entries to `AutoGenerate,IsolateApps` (takes the secret off disk against `iis2bleed`). Signs users out; encrypted data may become unreadable |

**Role-specific rotation (not silent skips):**

- **SharePoint:** `Set-SPMachineKey` then `Update-SPMachineKey -WebApplication <site>`, then `iisreset` on all farm nodes.
- **Exchange SE CU15:** key rotation only covered the ECP pool; install CU1 (`KB5086984`).
- **Multi-node farms (NLB / ARR / Shared Configuration):** do not rotate per node; coordinate shared key rotation and compare short SHA-256 fingerprints across nodes.
- **Standalone single-server RD Web Access:** rotation with `-IgnoreRds` is safe and only signs active users out; multi-node RDS farms stay skipped by default.

Backups go to `%ProgramData%\NemesIIS-Repair\KeyBackups-<host>-<time>` with the same Administrators + SYSTEM ACL lock as evidence. The final `SUMMARY` includes an `ASP.NET Keys:` line.

### Interim `iis2bleed` mitigate (CVE-2026-145705)

`-InterimMitigate` is opt-in for servers that cannot patch/reboot immediately. It sets `EnableHttp2Tls=0`, `EnableHttp2Cleartext=0`, and `EnableHttp3=0` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`. When IIS (W3SVC) is not installed it is skipped (`InterimMitigate skipped: IIS not present`; SUMMARY shows `skipped (IIS not present)`). ASP.NET key audit/rotation / `-ConvertExplicitKeysToAutoGen` is likewise `not applicable (IIS not present)` (`keys=n/a` on the RESULT line) on non-IIS machines. Caveats when applied: machine-wide, breaks gRPC, needs a reboot or `http.sys` restart, and should be verified with `curl --http2` negotiating HTTP/1.1. Prefer the cumulative update when possible (Server 2016 is not affected).

Elevated PowerShell on the server. The window stays open (CheckOnly, no install):

```powershell
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/, and append -GitHubRef <commit-sha>.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -CheckOnly -NoExit
```

## ScreenConnect

```powershell
#!ps
#timeout=1800000
#maxlength=200000
# Pin to a commit SHA: replace /main/ in the URL with /<commit-sha>/, and append -GitHubRef <commit-sha>.
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'NemesIIS-Repair'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Repair-NemesIIS.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/NemesIIS/Repair-NemesIIS.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -CheckOnly -Exit
```

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) for more ScreenConnect examples (2 hour timeout for Apply; a cumulative update can take most of that on Server 2016). Or use ScToolLauncher (**Updates** → NemesIIS repair) on Windows or Linux (Fedora/KDE, Arch/Omarchy): Auto reboot → `-Reboot`, Save evidence → `-SaveEvidence`, Include Exchange → `-IgnoreExchange`, Interim iis2bleed mitigate → `-InterimMitigate`, Convert explicit machineKey to AutoGen → `-ConvertExplicitKeysToAutoGen`, and **ASP.NET machine keys** → Off / Audit only / Rotate with repair / Rotate keys only.

## Hardening (December 2026)

The script has been hardened with comprehensive safety checks:

**IPv6 Public Address Detection (Critical)**
- Added missing reserved ranges: 192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32
- Excludes ISP IPv6 LAN delegations (e.g., 2601::/20) by extracting local /64 prefixes from server NICs
- Prevents internal-only IIS servers with ISP-delegated LAN addresses from being incorrectly classified as public

**Role Detection and Logging**
- Shows system role (Workstation/Server/Domain Controller) in output
- Uses role-appropriate wording in messages (e.g., "workstation, IIS not found" vs "IIS not found")
- Workstations with public-facing IIS are treated the same as servers (can be rebooted)

**Explicit Reboot Decision Logging**
- Every run prints: `REBOOT DECISION: Yes/No - reason`
- Makes ScreenConnect output show clearly why a system was or wasn't rebooted

**Interactive Session Handling**
- Logged-in interactive users are logged but do NOT block reboot
- Any machine with active IIS confirmed as public-facing will restart when needed

## Production hardening (v1.3.12)

Hands-off repair across Windows Server 2016 through 2025:

- Windows Update COM `0x80080005` / Server 2016 WU Express stalls fall through to Catalog download, then 64-bit `dism.exe /Online /Add-Package` after `expand.exe` extracts the `.cab`. SSU is still installed before the LCU. Search, download, and install COM calls are bounded (`BeginSearch` / `BeginDownload` / `BeginInstall`) so a stalled Express scan cannot hang the run.
- Every remote fetch uses an explicit HTTP timeout so a hung GitHub download of `Update-DotNetRuntimes.ps1` cannot stall `-CheckOnly`.
- Reboot uses `Invoke-CimMethod Win32_Process Create` with `shutdown.exe /r /t <delay> /f`, then verifies System Event ID 1074. Idle `TiWorker.exe` after `RebootPending` still does not block `-Reboot`.
- Post-reboot verification prefers tick-count uptime, CBS `Package_for_RollupFix` `CurrentState` (`96` pending, `112` installed), and Setup Event IDs 1/2/4. `Get-HotFix` is treated as lagging immediately after boot.
- Server 2016 DISM installs wait for `poqexec` (often 5-10 minutes) and note that 1-2 follow-up TrustedInstaller reboots may be required before Setup logs the KB as Installed.
- Live progress lines use `PHASE: <phase> | <detail>` for download, hash, expand, DPX, CBS planning, staging, commit, reboot, and key rotation. When `-ProgressUrl` / `-ProgressToken` (or `SC_BATCH_PROGRESS_URL` / `SC_BATCH_PROGRESS_TOKEN`) are set, each PHASE also POSTs `{"phase","message"}` to sc-batch with a 5s timeout. The token is never logged.
- Successful installs clean staged `.msu` / expanded `.cab` folders and keep logs, scripts, and `KeyBackups-*` (SYSTEM + Administrators only).

See [CVE_VERIFICATION.md](CVE_VERIFICATION.md) for official Microsoft sources confirming both CVEs require separate updates.

## Live Verification Matrix (v1.3.6)

Verified December 11–12, 2026 on clean `pre-nemesiis` snapshots of Windows Server IIS test VMs. Facts below are only what was live-tested; nothing else is claimed.

### OS patching and post-reboot verification

| Windows Server | Verified result |
| --- | --- |
| **2016** | Patched to Build `14393.9784`; `KB5134638` (Dec 2026 SSU) + `KB5143581` installed; `System.Web.dll` `4.7.4152.0`; post-reboot `-CheckOnly -Exit` exited `0 (patched)`. |
| **2019** | Full end-to-end **v1.3.6** live run from Build `17763.737` with `-Reboot -RebootWindowMinutes 1 -Exit` and a synthetic public-IP IIS log (`8.8.8.8`). Installed prerequisite SSU `KB5005112` (`0x0`), staged `KB5143582` (`0x00000BC2`, no `0x80240017`) and .NET (`KB5139772` / `KB5137290`, `ResultCode=3`). Step 4 detected idle `TiWorker` in **5 seconds** (no 20-minute stall), logged `REBOOT DECISION: Yes`, reported `PendingRestart` consistently in pre-reboot SUMMARY/`RESULT` (`exit=0`, no contradictory `NEEDS_REVIEW`), and triggered the automatic reboot with no manual intervention. Post-reboot `-CheckOnly -Exit` cleared stale `pending-reboot.json`, verified Build `17763.9625`, `KB5005112` / `KB5134639` / `KB5137290` / `KB5143582`, all 4 `System.Web.dll` copies at `4.7.4152.0`, and exited `0 (patched)` in **41.3 s** (skipping redundant WU search). |
| **2022** | Patched to Build `20348.6019`; `KB5143584`, `KB5137287`, `KB5134643` installed; `System.Web.dll` `4.8.4813.0`; post-reboot `-CheckOnly -Exit` exited `0 (patched)`. |
| **2025** | Patched to Build `26100.34034`; `KB5143580`, `KB5137282`, `KB5134634` installed; `System.Web.dll` `4.8.9366.0`; post-reboot `-CheckOnly -Exit` exited `0 (patched)`. |
| **2012 / 2012 R2** | Not yet live-tested on a VM (reported as unsupported / no Microsoft patch available; unit-tested). |

### Key mitigations and interim mitigate (patched Windows Server 2019 IIS)

Live-verified with suite **v1.3.6** on a patched Windows Server 2019 IIS test VM:

| Mode | Verified result |
| --- | --- |
| `-AuditAspKeysOnly -Exit` | `exit 0`. Discovered HKU `AutoGenKeys`, HKLM `AutoGenKeys`, and explicit `web.config` `<machineKey>` (HMACSHA256/AES); logged only path, type, algorithms, and short SHA-256 fingerprint with **zero raw key material** in stdout or saved logs. |
| `-RotateAspKeysOnly -Exit` | `exit 0`. Created `KeyBackups-*` folder with NTFS inheritance disabled and `SYSTEM` + `Administrators` Full Control only; rotated `web.config` to new valid 128-hex / 64-hex keys with zero log leaks; cleared `AutoGenKeys`; recycled all 3 IIS app pools cleanly; `http://localhost/` returned HTTP 200. |
| `-RotateAspKeysOnly -ConvertExplicitKeysToAutoGen -Exit` | `exit 0`. Converted explicit `web.config` `<machineKey>` to `AutoGenerate,IsolateApps` with valid XML and locked backup; `http://localhost/` returned HTTP 200. |
| `-InterimMitigate` | `exit 0`. Confirmed `-CheckOnly` dry-runs without modifying the registry; `-InterimMitigate -Exit` wrote `EnableHttp2Tls=0`, `EnableHttp2Cleartext=0`, and `EnableHttp3=0` (`REG_DWORD`) under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`. |

### Automated test suite

| Suite | Result |
| --- | --- |
| Pester unit tests (`NemesIIS/Repair-NemesIIS.Tests.ps1`) | **211/211 passed** |
| Strict 7-bit ASCII check (`linux/tests/test_nemesiis_ascii.py`) | **26/26 passed** |
| Smoke test (`NemesIIS/smoke-test.ps1`) | **PASSED** |
