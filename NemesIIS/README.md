# NemesIIS check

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
$wc=New-Object Net.WebClient; $wc.Headers.Add('User-Agent','NemesIIS-bootstrap/1.0.0'); $wc.Headers.Add('Accept','application/vnd.github.raw'); $script=$wc.DownloadString('https://api.github.com/repos/monobrau/work_ahk/contents/NemesIIS/Check-NemesIIS.ps1?ref=main'); & ([scriptblock]::Create($script)) -NoExit
```

## ScreenConnect

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1) (30 minute timeout). Or use ScToolLauncher (**Untested** → NemesIIS compromise check). The launcher downloads the script from GitHub `main`.

## Credit

Written by JV.
