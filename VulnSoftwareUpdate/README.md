# VulnSoftwareUpdate

Orchestrator for ConnectSecure-style **Vulnerability Remediation** software updates (ScreenConnect Commands `#!ps`).

Built for endpoints that may **not** have RMM patch management or Intune - ScreenConnect + winget/C2R is the remediation path. Checks what's installed, prints a clear per-product verdict, and can silently update common findings. Reuses existing handlers in this repo where they already exist.

Maintainer guide for the next vendor CVE (catalog Id vs standalone Check/Repair, launcher wiring, live testing): [docs/VULN-RESPONSE.md](../docs/VULN-RESPONSE.md).

## Ticket products covered

| Finding (approx.) | Catalog Id | Method |
| --- | --- | --- |
| Microsoft 365 Apps for business / enterprise | `M365Apps` | Delegates to [M365AppsUpdate](../M365AppsUpdate/) (Click-to-Run, not winget) |
| HP Support Assistant (extra) | `HpSupportAssistant` | Win10: **uninstall by default** (EOL/vulnerable SoftPaqs); Win11: update. `-CheckOnly` to assess only |
| Dell SupportAssist | `DellSupportAssist` | Updates an installed copy via Dell's bootstrapper. Does not install when absent. Skips OS Recovery, Remediation, and TechHub |
| .NET Framework / ASP.NET, .NET 6+ Runtime / Desktop / ASP.NET Core / SDK | `DotNet` | Delegates to [DotNetUpdate](../DotNetUpdate/) (.NET Framework security updates; .NET 6+ same-major security patches only) |
| Visual C++ 2005-2013 Redistributable | `VcRedistLegacy` | Delegates to [VisualCppUpdate](../VisualCppUpdate/) (final security build per installed year) |
| ShareX | `ShareX` | winget `ShareX.ShareX` |
| Adobe Acrobat (64-bit) / Reader | `AdobeAcrobat` | winget Reader 64-bit or Acrobat Pro (auto-picked) |
| Visual Studio Code (User) | `VSCode` | winget `Microsoft.VisualStudioCode` (user-scope may need a logged-on user) |
| Git | `Git` | winget `Git.Git` |
| GIMP | `GIMP` | winget `GIMP.GIMP.2` (pinned; avoids 2->3 major jump) |
| Winamp | `Winamp` | winget `Winamp.Winamp` |
| Greenshot | `Greenshot` | winget `Greenshot.Greenshot` |
| Microsoft Teams Network Assessment Tool | `TeamsNetworkAssessment` | **Manual** (no reliable winget package) |
| WinRAR | `WinRAR` | winget `RARLab.WinRAR` |
| Foxit PDF Reader | `FoxitReader` | winget `Foxit.FoxitReader` |
| 7-Zip | `SevenZip` | winget `7zip.7zip`, then remove every copy except the latest (x64 preferred) |
| Notepad++ | `NotepadPlusPlus` | winget `Notepad++.Notepad++` |
| Visual C++ 2015+ Redistributable (x64) | `VcRedistX64` | winget `Microsoft.VCRedist.2015+.x64` |
| Visual C++ 2015+ Redistributable (x86) | `VcRedistX86` | winget `Microsoft.VCRedist.2015+.x86` |
| PuTTY | `PuTTY` | winget `PuTTY.PuTTY` |
| WinSCP | `WinSCP` | winget `WinSCP.WinSCP` |
| VLC | `VLC` | winget `VideoLAN.VLC` |
| Edge WebView2 Runtime | `WebView2` | winget `Microsoft.EdgeWebView2Runtime` |
| PowerShell 7 | `PowerShell7` | winget `Microsoft.PowerShell` |
| FileZilla | `FileZilla` | Report only. Winget cannot redistribute FileZilla |
| KeePass | `KeePass` | winget `DominikReichl.KeePass` |
| KeePassXC | `KeePassXC` | winget `KeePassXCTeam.KeePassXC` |
| SumatraPDF | `SumatraPDF` | winget `SumatraPDF.SumatraPDF` |
| Azure CLI | `AzureCLI` | winget `Microsoft.AzureCLI` |
| GitHub CLI | `GitHubCli` | winget `GitHub.cli` |
| TreeSize Free | `TreeSizeFree` | winget `JAMSoftware.TreeSize.Free` |
| PowerToys | `PowerToys` | winget `Microsoft.PowerToys` |
| Windows Terminal | `WindowsTerminal` | winget `Microsoft.WindowsTerminal` |
| AWS CLI | `AwsCli` | winget `Amazon.AWSCLI` |
| Sysinternals Suite | `SysinternalsSuite` | winget `Microsoft.Sysinternals.Suite` |
| UltraVNC | `UltraVNC` | winget `uvncbvba.UltraVNC` |
| Python 3.11 | `Python311` | winget `Python.Python.3.11` (stays on 3.11; newest Windows build) |
| Python 3.12 | `Python312` | winget `Python.Python.3.12` (stays on 3.12; newest Windows build) |
| Python 3.13 | `Python313` | winget `Python.Python.3.13` (stays on 3.13; newest Windows build) |
| Python 3.14 | `Python314` | winget `Python.Python.3.14` (stays on 3.14; newest Windows build) |
| Zoom Workplace | `Zoom` | winget `Zoom.Zoom`. Does not touch Zoom Rooms, VDI, or the Outlook/Skype plugins. An upgrade can close an open meeting |
| TeamViewer Full / Host | `TeamViewer` | Official silent installer for CVE-2026-125690 / [TV-2026-1017](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/). Fixed floors by branch (15.84.7; Win7/8 -> 15.64.12; 14.7 Host -> 14.7.48883; 13.2 Host -> 13.2.36233). Never installs when absent. In-place `/S` keeps assignment/config. Drops active sessions |
| Google Chrome | `Chrome` | **Opt-in** - `-IncludeBrowsers` or `-Product Chrome` (may close sessions) |
| Microsoft Edge | `Edge` | **Opt-in** - `-IncludeBrowsers` or `-Product Edge` (may close sessions) |
| Mozilla Firefox | `Firefox` | **Opt-in** - `-IncludeBrowsers` or `-Product Firefox` (may close sessions). If winget is missing, the Mozilla full installer is used |

Not installed on the host -> `SKIPPED_NOT_INSTALLED` (not a failure).

Browsers are **not** in the default run. Use `-IncludeBrowsers` or explicit `-Product Chrome,Edge,Firefox`. Still out of scope: Slack/Teams, VPN, Java, EDR, Duo Proxy, GPU drivers.

## Modes

| Mode | Behavior |
| --- | --- |
| `-CheckOnly` | Verdicts only |
| Default | Update installed products that look behind (**excludes browsers**) |
| `-IncludeBrowsers` | Also process Chrome / Edge / Firefox (session-disruptive) |
| `-Product Id1,Id2` | Limit scope (e.g. `-Product ShareX,Git` or `-Product Chrome`) |
| `-List` | Print catalog IDs |
| `-ForceAppShutdown` | Passed to M365 C2R (closes Office apps; opt-in) |

Exit codes: `0` clean / all current or skipped, `2` updates still needed / manual / unknown, `1` hard error.

## ScreenConnect

Prefer **Commands tab** (`#!ps`) - see [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1). Bootstrap is `DownloadFile` into `%ProgramData%\VulnSoftwareUpdate\` then 64-bit `powershell.exe -File` (never `DownloadString` / `iex`).

**Check only (start here):**

```
#!ps
#timeout=900000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -CheckOnly -Exit
```

**TeamViewer only (CVE-2026-125690):**

```
#!ps
#timeout=600000
#maxlength=100000
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; $d=Join-Path $env:ProgramData 'VulnSoftwareUpdate'; New-Item -ItemType Directory -Force -Path $d|Out-Null; $f=Join-Path $d 'Update-VulnSoftware.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/monobrau/work_ahk/main/VulnSoftwareUpdate/Update-VulnSoftware.ps1',$f); $ps=Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'; if(-not(Test-Path -LiteralPath $ps)){$ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'}; & $ps -NoProfile -ExecutionPolicy Bypass -File $f -Product TeamViewer -CheckOnly -Exit
```

## Automate

See [Automate-Commands.ps1](Automate-Commands.ps1). Same DownloadFile + 64-bit `-File` pattern. Full log under `%ProgramData%\VulnSoftwareUpdate\Logs\`; stdout ends with a `RESULT:` line (keep under Automate truncation).

## Notes

- Designed for **ad-hoc vuln tickets** when the client has no (or incomplete) RMM/Intune patching. Windows Update alone will not cover most third-party apps or C2R Office.
- Requires **winget** on the endpoint for most third-party apps (SYSTEM context can be flaky; machine-scope installs work best).
- **M365 Apps** stays on Click-to-Run (same non-disruptive defaults as M365AppsUpdate).
- **.NET** stays on the installed major (e.g. 8.0.x -> latest 8.0.y); it will not jump to a newer major. **.NET Framework** (ASP.NET) gets its Windows Update security updates, and the CVE-2026-142748 fix from the Microsoft Update Catalog when Windows Update does not offer it. It does not reboot.
- **Visual C++ 2005-2013** (`VcRedistLegacy`) patches only years already installed. 2015+ stays on winget (`VcRedistX64` / `VcRedistX86`).
- **TeamViewer** (`TeamViewer`) patches installed Full/Host only (CVE-2026-125690). Compares to the fixed version for the installed branch, not "latest". Win7/8 targets 15.64.12. 14.x/13.x Full Client is MANUAL (in-product only). MSI/custom-config installs are upgraded in place with `/S` so assignment and ID stay. QuickSupport/portable copies under Downloads/Desktop are REVIEW only and are never deleted. An update drops active TeamViewer sessions.
- **Browsers** are opt-in (`-IncludeBrowsers`) because upgrades can close open sessions - still a primary remediation path when there is no browser policy ring.
- **HPSA on Windows 10** is uninstalled by default (SoftPaqs remain below patched builds / EOL). Windows 11 updates HPSA instead. Use `-CheckOnly` if you only want status.
- Winget upgrades use `--silent --disable-interactivity` (and `--scope machine` when possible).
- **7-Zip** (`SevenZip`) lists every installed copy, updates `7zip.7zip`, then uninstalls everything except the latest version. When the latest version is installed for both x64 and x86, the x64 copy is kept.
- Duo Authentication Proxy is intentionally out of scope (use the dedicated Duo tooling if needed).
- Add new products by extending the catalog in `Update-VulnSoftware.ps1`.

## Local

```powershell
.\Update-VulnSoftware.ps1 -List
.\Update-VulnSoftware.ps1 -CheckOnly
.\Update-VulnSoftware.ps1 -Product TeamViewer -CheckOnly
.\Update-VulnSoftware.ps1 -Product TeamViewer
.\Update-VulnSoftware.ps1 -Product Git,ShareX
.\Update-VulnSoftware.ps1 -IncludeBrowsers -CheckOnly
```
