# NemesIIS check

To patch, see [NemesIIS repair](#nemesiis-repair).

Read-only check of a Windows IIS server for NemesIIS (CVE-2026-142748) indicators of compromise. The script changes nothing on the server. It writes a CSV of every result to `C:\Users\Public\NemesIIS-Check` (`-ReportFolder`).

| Status | Meaning |
| --- | --- |
| `CLEAN` | Nothing found, and every data source the check needs was available |
| `REVIEW` | Something was found that a person should look at. Not proof of compromise |
| `INCOMPLETE` | Nothing found, but a data source was missing (log off, rolled over, Defender not installed), so the check cannot vouch for the server |

Exit `0` when every check is clean. Exit `1` when something needs review. Exit `2` when nothing was found but a check was incomplete.

Run it elevated. A run that is not elevated stops with exit `2`. 32-bit PowerShell (common under ScreenConnect) restarts the check in 64-bit PowerShell. See `Get-Help .\Check-NemesIIS.ps1 -Full` for `-Since`, `-DeploymentWindow`, `-AllowedDefenderExclusions`, and the URI length options.

The last check reports whether the CVE-2026-142748 .NET Framework update is installed. A missing update counts as `REVIEW`. Patch it with [DotNetUpdate](../DotNetUpdate). The fix table matches the one in `Update-DotNetRuntimes.ps1`; update both together.

## PowerShell

Elevated PowerShell on the server. The window stays open:

```powershell
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Check-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -NoExit
```

## ScreenConnect

```powershell
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Check-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -Exit
```

Or use ScToolLauncher (**Untested** → NemesIIS compromise check). The launcher downloads the script from GitHub `main`.

## Credit

Written by JV.

# NemesIIS repair

`Repair-NemesIIS.ps1` installs both NemesIIS fixes on any Windows PC or server, with or without IIS:

1. The 2026-12-10 out-of-band Windows update for **CVE-2026-105519** (IIS access-restriction bypass, exploited). It counts as installed when the build is at the patched UBR, the KB or its Hotpatch KB is installed, or a later month's cumulative update is installed. Install order: Windows Update first, then the Microsoft Update Catalog (`wusa`, or DISM when the package comes with a checkpoint update).
2. The 2026-12-08 .NET Framework update for **CVE-2026-142748**, through [DotNetUpdate](../DotNetUpdate) `-FrameworkOnly`. .NET 6+ and the IIS hosting bundle are not touched, so IIS is not restarted.

| Windows | Out-of-band KB | Patched build |
| --- | --- | --- |
| Server 2025 | 5143580 (Hotpatch 5143588) | 26100.34034 |
| Server 2022 | 5143584 | 20348.6019 |
| Server 2019, Windows 10 1809 | 5143582 | 17763.9625 |
| Server 2016, Windows 10 1607 | 5143581 | 14393.9784 |
| Windows 11 24H2, 25H2, 26H2 | 5143579 (Hotpatch 5143587) | 26100/26200/26300.10251 |
| Windows 11 26H1 | 5143578 | 28000.3782 |
| Windows 10 21H2, 22H2 | 5143583 | 19044/19045.7943 |

Server 2012 / 2012 R2 have no Microsoft fix for either CVE (only third-party 0patch micropatches). The script reports them and changes nothing. Windows 11 23H2 is not in the out-of-band list either.

Both fixes take effect only after a restart. Without `-Reboot` the script never restarts. With `-Reboot` it restarts only a public-facing IIS machine (server or workstation) that needs a restart; everything else is patched and left for its normal restart. Public-facing means an IIS log written in the last 7 days has a request from a public IP address. Behind a reverse proxy or load balancer the logs only show private addresses, so pass `-PublicFacing` (or `-Internal`) to skip the log check. The restart is the whole computer, scheduled 60 seconds out; `shutdown /a` cancels it.

`-SaveEvidence` saves a snapshot before anything changes: processes with command lines, connections, sessions, services, tasks, DNS cache, local admins, `applicationHost.config`, the Security/System/Application/PowerShell event logs, and a [compromise check](#nemesiis-check) report. It goes to `%ProgramData%\NemesIIS-Repair\Evidence-<host>-<time>`, readable only by Administrators and SYSTEM. `-CheckOnly` reports without installing or restarting.

Exit `0` patched (restart scheduled or not needed), `3` patched but a restart is still needed, `2` a fix is missing or not published for this Windows version, `1` error or not elevated.

**Logs:** Each run writes a full log to `C:\ProgramData\NemesIIS-Repair\Logs\NemesIIS-Repair-<COMPUTERNAME>-<yyyyMMdd-HHmmss>.log` (or `NemesIIS-Check-<COMPUTERNAME>-<yyyyMMdd-HHmmss>.log` for the check). The last 30 logs are kept. ScreenConnect cuts command output at ~5000 characters, so the log path is printed early and again in the final summary.

### ASP.NET machineKey / AutoGenKeys (v1.2.0)

If a server may have been compromised, patching does not remove what an attacker left behind. Microsoft advises rotating ASP.NET machine keys. `Repair-NemesIIS.ps1` can audit and optionally rotate them without ever printing raw key material (path, type, algorithms, and a short SHA-256 fingerprint only).

| Mode | Switches | Behavior |
| --- | --- | --- |
| Read-only audit | `-AuditAspKeys` (also automatic with `-CheckOnly` when IIS is present) | Scans `HKU\<SID>\Software\Microsoft\ASP.NET\*\AutoGenKeys` and static `<machineKey>` entries in 32/64-bit .NET `machine.config` / root `web.config`, IIS `applicationHost.config`, and site/app `web.config` files |
| Rotate with repair | `-RotateAspKeys` | After **both** NemesIIS patches are confirmed installed, backs up then removes AutoGenKeys (so ASP.NET regenerates) and regenerates static hex keys. Skipped on Exchange / SharePoint / RDS / Cluster unless `-IgnoreExchange`, `-IgnoreSharePoint`, `-IgnoreRds`, or `-IgnoreCluster` |
| Keys only | `-AspKeysOnly` with `-AuditAspKeys` and/or `-RotateAspKeys` (or `-AuditAspKeysOnly` / `-RotateAspKeysOnly`) | Skips Windows Update / .NET patching and reboot scheduling; after rotation, recycles IIS app pools |

Backups go to `%ProgramData%\NemesIIS-Repair\KeyBackups-<host>-<time>` with the same Administrators + SYSTEM ACL lock as evidence. The final `SUMMARY` includes an `ASP.NET Keys:` line.

Elevated PowerShell on the server. The window stays open (CheckOnly, no install):

```powershell
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -CheckOnly -NoExit -GitHubRef $ref
```

## ScreenConnect

```powershell
#!ps
#timeout=1800000
#maxlength=200000
$ref='main'; $ProgressPreference='SilentlyContinue'; try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}; $wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-Repair-bootstrap/1.2.0'); $script=$wc.DownloadString("https://raw.githubusercontent.com/monobrau/work_ahk/$ref/NemesIIS/Repair-NemesIIS.ps1"); & ([scriptblock]::Create($script)) -CheckOnly -Exit -GitHubRef $ref
```

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) for more ScreenConnect examples (2 hour timeout for Apply; a cumulative update can take most of that on Server 2016). Or use ScToolLauncher (**Untested** → NemesIIS repair) on Windows or Linux (Fedora/KDE, Arch/Omarchy): Auto reboot → `-Reboot`, Save evidence → `-SaveEvidence`, Include Exchange → `-IgnoreExchange`, and **ASP.NET machine keys** → Off / Audit only / Rotate with repair / Rotate keys only.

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

See [CVE_VERIFICATION.md](CVE_VERIFICATION.md) for official Microsoft sources confirming both CVEs require separate updates.
