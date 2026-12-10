# NemesIIS

**Check-NemesIIS.ps1** — Read-only check of a Windows IIS server for NemesIIS (CVE-2026-142748) indicators of compromise. The script changes nothing on the server. It writes a CSV of every result to `C:\Users\Public\NemesIIS-Check` (`-ReportFolder`).

**Repair-NemesIIS.ps1** — Emergency patch deployment for CVE-2026-105519 and CVE-2026-142748. Installs updates and **reboots ONLY confirmed public-facing IIS servers**. Hardened with multiple safety checks.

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
$wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/NemesIIS/Check-NemesIIS.ps1?ref=main'); & ([scriptblock]::Create($script)) -NoExit
```

## ScreenConnect

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) (30 minute timeout). Or use ScToolLauncher (**Untested** → NemesIIS compromise check). The launcher downloads the script from GitHub `main`.

---

## Repair-NemesIIS.ps1

Emergency patch deployment for the December 2026 NemesIIS campaign. Installs two remediation fixes:
- CVE-2026-105519 out-of-band cumulative update
- CVE-2026-142748 .NET Framework update (via `Update-DotNetRuntimes.ps1`)

### Reboot Policy (HARD REQUIREMENT)

**Reboots ONLY IIS servers that are CONFIRMED public-facing.** Any case that is unclear, unknown, or errored will NOT reboot.

Public-facing determination requires **multiple confirmations**:
- IIS is installed and running
- IIS logs show requests from **public IPv4 addresses** (excludes RFC1918, CGNAT, all reserved ranges)
- For IPv6: excludes ISP LAN delegations (checks if client is in the server's local IPv6 prefix)
- Server has a **public, non-loopback IP** on a local NIC
- Server is **NOT** Exchange, RDS Gateway/Web, or failover cluster node (unless overrides are passed)
- **No interactive user sessions** logged in (unless `-IgnoreSessions`)

### Additional Safety Features

1. **Stale pending reboot flags ignored** — only reboots if THIS run installed updates requiring restart
2. **Failed installs block reboot** — any install failure prevents reboot
3. **`-PublicFacing` guard** — requires exact `-ConfirmHost` match to prevent accidental fleet-wide use
4. **Random jitter** — 0-5 minute delay (configurable) prevents simultaneous reboots of load-balanced pairs
5. **Installer timeout** — prevents hangs; terminates stuck wusa/DISM processes
6. **Fail-closed fetching** — script download failures stop execution (using raw.githubusercontent.com, rate-limit safe)
7. **Explicit decision logging** — every host gets a clear `REBOOT DECISION: Yes/No - reason` line

### Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0`  | Already patched, or patched successfully (no reboot needed, or reboot scheduled) |
| `1`  | Error (install failed, cannot determine status, or safety check blocked action) |
| `2`  | Incomplete (needs manual review, e.g., `-CheckOnly` found updates available) |

### Usage

**Check status only:**
```powershell
.\Repair-NemesIIS.ps1 -CheckOnly
```

**Patch and reboot (default, safe):**
```powershell
.\Repair-NemesIIS.ps1
```

**Patch without reboot:**
```powershell
.\Repair-NemesIIS.ps1 -PatchOnly
```

**Force public-facing mode (requires explicit host confirmation):**
```powershell
.\Repair-NemesIIS.ps1 -PublicFacing -ConfirmHost "WEB01"
```

### ScreenConnect

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) for ready-to-paste `#!ps` commands:
- **Repair** — Full patch and reboot (2-hour timeout)
- **Repair - Check Only** — Report status (30-minute timeout)
- **Repair - Patch Only** — Install updates but don't reboot (2-hour timeout)

### Parameters

| Parameter | Description |
| --------- | ----------- |
| `-CheckOnly` | Report status only; do not install or reboot |
| `-PatchOnly` | Install updates but do not reboot |
| `-PublicFacing` | Assert this server is public-facing (requires `-ConfirmHost`) |
| `-ConfirmHost` | Required with `-PublicFacing`; must match computer name exactly |
| `-IgnoreSessions` | Reboot even if interactive sessions are logged in |
| `-IgnoreExchange` | Reboot Exchange servers (use only during maintenance) |
| `-IgnoreRds` | Reboot RDS Gateway/Web servers (use only during maintenance) |
| `-IgnoreCluster` | Reboot cluster nodes (use only during maintenance) |
| `-RebootDelayMinutes` | Random jitter before reboot (0-N minutes, default 5) |
| `-TargetKBs` | Restrict to specific KB numbers (comma-separated) |
| `-WorkingDirectory` | Download folder (default: `%ProgramData%\NemesIISRepair`) |

### Testing

Run `Repair-NemesIIS.Tests.ps1` with Pester 5+:
```powershell
Invoke-Pester -Path .\Repair-NemesIIS.Tests.ps1
```

Test coverage includes:
- IPv4/IPv6 private range detection (RFC1918, CGNAT, reserved, documentation ranges)
- ISP IPv6 LAN prefix exclusion (prevents LAN-only servers from being classified as public)
- Stale pending reboot flag handling
- Failed install blocking
- Excluded role detection (Exchange, RDS, cluster)
- `-PublicFacing` safety guard
- Installer timeout

---

## Credit

**Check-NemesIIS.ps1** written by JV.

**Repair-NemesIIS.ps1** created by Claude (Cursor Agent), based on Check-NemesIIS.ps1 and Update-DotNetRuntimes.ps1.
