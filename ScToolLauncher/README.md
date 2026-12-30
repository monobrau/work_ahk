# SC Tool Launcher

AutoHotkey v2 hotkey picker for **any** ScreenConnect-ready tool shortcut — remediation, cleanup, discovery, IR helpers, and more — not limited to vulnerability tools.

Copies a ready-to-paste Commands `#!ps` (or PowerShell one-liner) bootstrap onto the clipboard. The remote host downloads/runs the script from GitHub.

- Hotkey: **Ctrl+Shift+Alt+S** (edit `HotkeySpec` / `HotkeyLabel` at the top of the script; Win+Alt combos are often reserved by Windows/OEM)
- Tray: clipboard icon from `ScToolLauncher.ico` (taskbar and window use it too). Menu still includes **Reload Script**, plus **Open SC Tool Launcher**
- After editing `ScToolLauncher.ahk`, use GUI **Reload**, tray **Reload Script**, or exit and re-run. The hotkey alone does **not** reload the catalog from disk.
- Installed copies (for example `%LOCALAPPDATA%\WorkShortcuts\app` via Keeper Fill) are not git checkouts. Update them with Keeper Fill tray **Check for updates now**, then **Update now** (shown as **Update now (N new)** when an update is waiting) and confirm. When this copy is a git checkout on `main` and GitHub is ahead, a startup prompt offers `git pull --ff-only` and a restart; tray **Update launcher** runs the same check. Offline or local commits that are not on GitHub are left alone. When the launcher is not a checkout, the tray item is **Update via Keeper Fill…** and points at that Keeper Fill menu path.
- Starts in the tray (window stays hidden until **Open** or the hotkey)
- Keeper Fill’s tray **SC Tool Launcher enabled** can turn this off. Preference: `%LOCALAPPDATA%\WorkShortcuts\sc_tool_launcher_enabled`. When `false`, this script exits on start; Keeper Fill stops any running copy and starts it again when you re-enable.
- First open selects **Help** (root item) with intro / how-to on the right; categories stay collapsed
- Layout: **two columns** — tool tree on the left, mode/options/actions on the right (fits shorter screens)
- Formats: ScreenConnect Commands `#!ps` (default), ConnectWise Automate (DownloadFile + 64-bit `-File`, no headers), or Plain PowerShell
- Modes/options depend on the tool (Scan, Update/Remediate/Delete, Force, etc.)
- Tool list is a **TreeView** grouped by category, with subfolders (Webroot, Huntress, Automate, HP, Dell, …). The Find box above it matches name, client, folder, and category. Ctrl+F focuses it. Escape clears it.
- Each selection shows a short **About** blurb and **Open docs in browser** (GitHub README / folder)

## Catalog (GUI groups)

Categories start **collapsed**. Related tools sit in **subfolders** (Webroot, Huntress, ConnectSecure, Automate, HP, Dell, Windows Update). Labels list what is under each group:

### Updates

| Tool | Source |
| --- | --- |
| Vulnerable software updater (catalog) | this repo |
| Vulnerable Python cleanup | this repo `PythonCleanup` — uninstalls end-of-life CPython and builds older than the current security release. A newer copy does not keep the old one. Does not install a replacement |
| Microsoft 365 Apps (Click-to-Run) | this repo |
| .NET runtime / SDK patches | this repo `DotNetUpdate` v1.3.8 — .NET Framework 3.5/4.x and ASP.NET security updates (Windows Update, catalog fallback for the current monthly CU and the CVE-2026-142748 floor), plus .NET 6+ and the IIS hosting bundle on the installed major. Warns on EOL majors and stale side-by-side copies. Optional Skip IIS hosting bundle (`-SkipHosting`) so IIS is not restarted. Default no reboot |
| Visual C++ 2005-2013 redistributables | this repo `VisualCppUpdate` — last security build per installed year |
| EOL dependency use | this repo `EolDependencyAudit` — which processes load EOL runtimes. Scan measures Security-log size; apply audits sentinel DLLs and keeps hit counts |
| EOL dependency audit GPO | this repo `EolDependencyAudit` — run on a DC. Downloads the audit script, stages it on NETLOGON, and creates the GPO |
| HP Support Assistant | this repo |
| HP Image Assistant | this repo `HpImageAssistant` — HP PCs only. Downloads HPIA 5.3.7 and installs unattended (SSM) SoftPaqs. Default no reboot |
| Lenovo system update | this repo `LenovoSystemUpdate` — Lenovo PCs only. Commercial Vantage Lite installs updates that do not force a reboot. First run downloads about 657 MB. Default no reboot |
| Dell SupportAssist | this repo `DellSupportAssistUpdate` — update only when already installed; leaves OS Recovery, Remediation, and TechHub |
| Classic Teams remnants | this repo |
| Windows Server update prep | this repo `WindowsUpdatePrep` — OS-aware prep before server patching. Server 2016: SSU, stuck WU reset, cache, WinSxS. 2019/2022/2025: light health checks. Default no reboot |
| Windows Update → quality | this repo `WindowsUpdate` — pre-check + CU/security/SSU. Default no reboot; optional auto reboot. Servers skipped unless Allow Windows Server is confirmed |
| Windows Update → feature | this repo `WindowsUpdate` — pre-check + in-place Windows 11 ISO upgrade. Fido first, fallback ISO if Fido fails. Skip Fido downloads the hosted ISO directly. 4h timeout. Default no reboot. Servers skipped unless confirmed |
| Windows Update → BIOS / firmware | this repo `WindowsUpdate` — BIOS, UEFI, and system firmware only. Other drivers stay. Default no reboot. Servers skipped unless confirmed |
| NemesIIS repair | this repo `NemesIIS` v1.3.8 — installs the CVE-2026-105519 out-of-band Windows update and the CVE-2026-142748 .NET Framework update on any PC or server (live-tested Server 2016/2019/2022/2025). SSU preflights: Server 2016 KB5134638, Server 2019 KB5005112 / stack >= 10.0.17763.2108. Auto reboot restarts only public-facing IIS machines; a pending-reboot marker lets a follow-up `-Reboot` finish a prior run. Save evidence snapshots the machine first. Opt-in: Interim iis2bleed mitigate (`-InterimMitigate`, disable HTTP/2+3) and Convert explicit machineKey to AutoGen (`-ConvertExplicitKeysToAutoGen`, single-server). ASP.NET machine keys: Off / Audit only / Rotate with repair / Rotate keys only (never prints raw key material). Strong IOCs → evidence preserve + `ISOLATE AND REBUILD` (skips auto-reboot/key rotation). Ends with a `RESULT:` line. The `-PublicFacing` / `-Internal` overrides are in `NemesIIS/ScreenConnect-Commands.ps1`. Exit 0 patched, 3 restart needed, 2 missing or no fix, 1 error. 2-hour timeout |

### ScreenConnect

| Tool | Repo |
| --- | --- |
| Rogue instance IDs | this repo `ScreenConnectRogueHunt` — one line per distinct instance ID; ROGUE if a live install is not on the allow list. Event-only IDs are History |
| Remove rogue ScreenConnect | this repo `ScreenConnectRogueHunt` — uninstall and delete installs that are not on the allow list. Allow-listed IDs stay |
| GPO / MSI finder | [screenconnect-gpo-msi-finder](https://github.com/monobrau/screenconnect-gpo-msi-finder) |
| Temp file cleanup | [screenconnect-temp-cleanup](https://github.com/monobrau/screenconnect-temp-cleanup) **v1.7.1** — CVE-2026-84869 advisory is report-only; in-use/installed clients are never deleted |

### OEM

| Tool | Repo |
| --- | --- |
| HP → Touchpoint Analytics | [hp-touchpointanalytics-cleanup](https://github.com/monobrau/hp-touchpointanalytics-cleanup) |
| HP → bloat / Wolf (mark05e gist) | [gist](https://gist.github.com/mark05e/a79221b4245962a477a49eb281d97388) — downloads `Remove-HPbloatware.ps1` and runs it (no dry-run; Wolf / Sure Click / HP AppX) |
| Dell → SARemediation Backup (CW/SC) | [dell-saremediation-cleanup](https://github.com/monobrau/dell-saremediation-cleanup) **v1.4.4** — EnumerateFiles + skip VersionInfo-identified non-CW PEs; 60 min timeout; reload AHK for `?v=1.4.4` |
| Dell → TechHub | this repo `DellTechHubCleanup` — scan/remove TechHub, DTP, and SupportAssist (S1 false positive on `techhub.dll`). Dell Update stays |

### Antivirus

| Tool | Repo |
| --- | --- |
| Windows Defender repair | this repo `WindowsDefenderRepair` — PowerShell only. Scan: services + RTP + tamper. Apply: full RTP repair (services + policy + PassiveMode + preferences). Optional nuclear: `MpCmdRun -ResetPlatform` |
| Webroot → fleet status | this repo `Get-WebrootFleetStatus.ps1` — DC/RSAT: AD computer list + C$ check for WRSA / WRData / GPO log. CSV in Temp |
| McAfee remnant cleanup | this repo — AppX + `Program Files\McAfee` leftovers |
| Webroot → uninstall GPO | this repo `WebrootUninstallGpo` — DC/RSAT Immediate Task plus leftover sweep |
| Cylance / Webroot cleanup | [windows-av-cleanup](https://github.com/monobrau/windows-av-cleanup) — offboarding / remnant sweep after migration |

AV passwords/keys are only embedded in the clipboard snippet if you type them — nothing is stored in the script.

### Hardening

| Tool | Source |
| --- | --- |
| WinVerifyTrust padding check | this repo `WinVerifyTrustPadding` — CVE-2013-3900 registry check. Apply writes both views. Does not reboot |
| Speculative Store Bypass | this repo `SpeculativeStoreBypass` — CVE-2018-3639 SSBD registry bits. Does not install Windows updates, firmware, or reboot |
| Disable PowerShell 2.0 | this repo `PowerShellV2Disable` — DISM disable of V2 + V2Root. Apply only. Does not reboot |

### Agents

| Tool | Source |
| --- | --- |
| SentinelOne silent install | this repo `SentinelOneInstall` — paste site/group token in GUI; optional URL or on-disk EXE/MSI |
| SentinelOne unload (passphrase) | Inline — finds `SentinelCtl.exe` and runs `unload -slam -k`. Passphrase is GUI-only and is not saved |
| ConnectSecure → silent install | this repo `ConnectSecureInstall` — paste the official install script; `-c`, `-e`, and `-j` are filled from it and are not saved. OS dropdown defaults to Windows (agentlink + leftover cleanup). Mac, Linux, ARM, and ARM-32 copy the portal shell command. Default option on Windows: skip if agent is Running |
| ConnectSecure → agent repair + reinstall | this repo — wipe then reinstall (same pasted script). Default option: skip if agent is Running; uncheck to force wipe |
| Huntress → silent install | this repo `HuntressInstall` — account key from `HUNTRESS_ACCOUNT_KEY`; org key in GUI; Force = rip and replace now (no reboot); optional schedule = SYSTEM tasks + cleanup + reboot at a date/time you pick |
| Huntress → Verify scheduled reboot | Inline — host time, recent User32 1074 shutdown events, HuntressSC task query |
| Huntress → Cancel scheduled reboot | Inline `shutdown.exe /a` — aborts a pending shutdown.exe countdown (use if Huntress schedule armed a reboot) |
| Automate → agent uninstall | this repo `AutomateUninstall` — scan or remove the LabTech / Automate remote agent. ScreenConnect stays. Force = allow a probe agent |
| Automate → agent reinstall | this repo `AutomateUninstall` — reinstall from the server, location, and cached MSI already on the PC. No token. New agent ID, same location |

Huntress account key is the user environment variable `HUNTRESS_ACCOUNT_KEY`. The launcher reads it when copying a snippet. Org keys, ConnectSecure tokens, SentinelOne tokens and uninstall passphrases, Automate installer tokens, and the RemoteOps enroll token stay GUI-only. The RemoteOps portal URL is `[RemoteOps] Portal=` in `local-defaults.ini`. Do not paste live tokens into tickets or git.

### Forensics

| Tool | Repo |
| --- | --- |
| HarkinsCollector (event logs) | [ExceedingLife/HarkinsCollector](https://github.com/ExceedingLife/HarkinsCollector) — zip under `C:\ForensicLogs` |
| Forensic Investigator (Sysinternals) | this repo `ForensicInvestigator` **v3.1.3** — zip under `C:\SecurityReports`, then the loose CSVs and EventLogs/Artifacts folders are deleted |
| Malwarebytes ADWCleaner | [ADWCleaner](https://www.malwarebytes.com/adwcleaner) — silent `/eula /clean /noreboot` |
| PUP remnant cleanup | this repo `PupRemnantCleanup` — family dropdown (All on host, or one catalog id). Dry-run reports what is present; Remediate deletes those families |
| PUP install block | this repo `PupRemnantCleanup` — stops those catalog program names and shows a warning. Re-apply after a family is added |
| NemesIIS compromise check | this repo `NemesIIS` v1.3.8 (script by JV) — read-only CVE-2026-142748 / iis2bleed indicator check for IIS servers, plus `System.Web.dll` patch verification. Status `NO_EVIDENCE_FOUND` (not bare CLEAN). Exit 0 no evidence, 1 review, 2 incomplete. CSV under `C:\Users\Public\NemesIIS-Check`. 30 min timeout. Live-verified on Server 2019 (VM 156) |

Harkins / Forensic Investigator use **Process-scoped** `Set-ExecutionPolicy Bypass` plus `Invoke-RestMethod -OutFile` then `&` run. ADWCleaner downloads the vendor EXE and runs `Start-Process -Wait`. Prefer elevated PowerShell. NemesIIS check uses DownloadFile + 64-bit `-File` (same short bootstrap as NemesIIS repair).

### Microsoft 365

| Tool | Source |
| --- | --- |
| Inky / IPW transport rules | this repo — requires `Connect-ExchangeOnline` on an admin workstation; Scan lists, Delete removes (no `Read-Host`) |
| INKY / usecure / Skout enterprise apps | this repo `EntraVendorAppRemoval` — PowerShell one-liner only, pasted into Backstage on an admin PC. Scan lists matches. Apply opens the picker. App ids differ per tenant |
| Entra users, service accounts, BitLocker | this repo `EntraIntuneEvidence` — PowerShell one-liner only, pasted into Backstage on an admin PC. One run writes the authorized-user list, likely service accounts, and BitLocker per workstation to OneDrive |
| M365 access review | this repo `EntraIntuneEvidence` — user-list workbook under the same OneDrive folder. Summary and suggestions are off unless that option is checked |

### This PC

Tools pasted into Backstage or a local window on this computer, not a client session.

| Tool | Source |
| --- | --- |
| Pale Moon Portable | this repo `PaleMoonPortable` — Backstage PowerShell on this PC only. No Commands snippet. Official portable build, SHA256 from the Pale Moon download page, files in `C:\ProgramData\PaleMoonPortable` |
| Run Pale Moon Portable | this repo `PaleMoonPortable` — launches that same folder. Does not download |

### Untested

Park tools here until they have been validated on a host. Add `"Category", "Untested"` on the tool Map.

| Tool | Source |
| --- | --- |
| PHP use | this repo `PhpUse` — read-only on workstations and Windows Server. Servers are not skipped. Download is pinned to commit `1c67472` and checked with SHA256 |
| Deploy ScreenConnect client via GPO | this repo `ScreenConnectGpoDeploy` — stage the instance MSI on NETLOGON; Immediate Task installs when the client service is missing |
| Automate GPO deploy | this repo `AutomateGpoDeploy` — bake the location MSI and create the install GPO |
| Unquoted service paths | this repo `UnquotedServicePath` — read-only. Action needed includes the elevated `sc.exe` command that quotes the binary. Defender and Sense are left alone |
| Removable storage IDs | this repo `RemovableIds` — read-only. Lists USB/SD removable storage with device IDs for whitelisting (disk model, USBSTOR instance, disk/reader serial, VID_PID, SD CID on native hosts, raw CID and manufacturing date on a built-in slot, drive letter, volume serial, size). Flags generic serials. USB storage history. CSV export to %TEMP% |
| RemoteOps enroll (token) | Inline — one-time portal token in the GUI; paste `#!ps` on the client host |
| RemoteOps remove | Inline — runs `remoteops-remove.ps1` from the portal, or `C:\ProgramData\RemoteOps` if the portal is down |
| Active Directory review (over tunnel) | this repo `ActiveDirectoryReview` — elevated PowerShell on this PC; Peer IP in the GUI; CSVs and `Summary.txt` under `Documents\ADReview` |

### Clients

Grouped by client name. Campaign tools that are not meant for general use.

| Client | Tool | Source |
| --- | --- | --- |
| Clients | Acrobat XI removal (EOL) | this repo `ClientSpecific/AcrobatXiRemoval` — scan XI + Foxit; uninstall XI (skip if no Foxit unless Force); 20 min timeout; MSI mutex wait / 1618 retry |
| Clients | Outlook disable local cache | this repo `OutlookDisableCache` — scan every profile, or force classic Outlook online-only and delete `.ost` / `.nst` |
| Clients | Stale user profiles | this repo `StaleUserProfile` — scan Windows profiles older than the age picked in the launcher (default 2 months), then remove only that list. Accounts stay |

### Dell SARemediation Backup cleanup

Launcher exposes **Backup hygiene only** (no SupportAssist / full SARemediation uninstall — those paths caused SC drops / reboot risk):

- **Default:** `-Delete -BackupsOnly` — remove ScreenConnect/ConnectWise-like files under `Snapshots\Backup`
- **Optional:** clear entire Backup folder contents
- Prefer **PowerShell**; then run **ScreenConnect temp cleanup**
- `PENDING_REBOOT` = reboot to finish locked deletes

Upstream script still supports full uninstall switches for rare manual use; they are not offered in this launcher.

## Requirements

- [AutoHotkey v2](https://www.autohotkey.com/) installed

## Run

From the repo root, double-click [ScToolLauncher.cmd](../ScToolLauncher.cmd). That starts this script with AutoHotkey v2 and leaves the window in the tray.

```text
ScToolLauncher.ahk
```

Double-click the script itself if you are already in this folder.

## Usage

1. Press **Ctrl+Shift+Alt+S** (or use the tray menu).
2. Select a tool, mode, and options.
3. **Copy to clipboard**.
4. Paste into ScreenConnect **Commands** (`#!ps`) or **PowerShell** (one-liner format).
   Commands snippets set TLS 1.2 via numeric `3072` (not `::Tls12`) and re-launch
   a probed 5.1 host (`SysNative` first — 32-bit SC often Wow64-redirects
   `System32\powershell.exe` back to v2). Huntress is an exception: it downloads
   the vendor EXE inline so a 2.0-only guest can still install.

## Bump versions

- **Scripts in this repo:** update `UaVer` / `UaPrefix` to match each tool’s `ScreenConnect-Commands.ps1`.
- **Raw / IrmOutFile repos:** update `UaVer` to match the `?v=` cache-buster in that repo’s README (flag `CacheBust`).
