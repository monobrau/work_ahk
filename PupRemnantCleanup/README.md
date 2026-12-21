# PUP remnant cleanup

Definition-driven leftover sweep for toolbars and search hijackers. **Ask Toolbar / Ask.com** is the first family. Add the next PUP as another catalog entry in `Invoke-PupRemnantCleanup.ps1` (`Get-PupCatalog`).

Default is a **dry-run of every catalog family** (Ask Toolbar, MediaArena PDF converters, AppSuite/TamperedChef PDF Editor, Wave Browser, OneLaunch, fake converter installers, Browser Assistant, PC App Store, PDFStunner, Free PDF Plus) and reports whatever is actually on the host. Pass **`-Name AskToolbar`** (or several ids) to limit to some families. Pass **`-Remove`** (or **`-Remediate`**) to delete every removable finding for those families. Chromium / Firefox preference files are **reported only** — never rewritten (live JSON / `prefs.js`).

Huntress (or similar) often already removed `Scheduled Update for Ask Toolbar` and `updatetask.exe`. This finishes what is typically left behind.

Matches stay specific (`Ask Toolbar`, `Ask.com`, `AskToolbar`, `APN`). A bare `Ask` is not used, so Copilot and other help UI are not flagged.

## Catalog

| Id | What it targets |
| --- | --- |
| `AskToolbar` | Ask.com / Ask Toolbar / APN folders, ARP, registry, leftover tasks/services, IE search scopes, Run keys, `ask.com` prefs |
| `MediaArena` | PdfPower / PdfMagic / zip-gif converters, Blazer Browser (`blazer.exe`, `blazer_updater.exe`, `blazer_proxy.exe`, `blazer_installer.exe`, `BlazerSetup.exe`), `searchpoweronline.com` hijack, Desktop/Downloads leftovers |
| `AppSuitePdf` | AppSuite-PDF.msi / TamperedChef `PDF Editor` / ManualFinderApp (not Foxit or Adobe) |
| `WaveBrowser` | Wavesor Wave Browser (`WaveBrowser-StartAtLogin`) |
| `OneLaunch` | OneLaunch / OneStart launcher adware, including OneBUpdate and `%LocalAppData%\ob\onebupdate` |
| `FakePdfConverter` | ConvertMate, Easy2Convert, UpdateRetriever, PDFConvertSetup, and related malvertising converter installers |
| `BrowserAssistant` | Per-user `AppData\Roaming\Browser Assistant` (Blaze Media helper PUP), updater, `BAv*.msi`, `NetTwoUpdater` |
| `PCAppStore` | PC App Store (`PCAppStore.exe`, `PcAppStoreSRV.exe`) under the user profile or Program Files. Shared names `Watchdog.exe`, `AutoUpdater.exe`, and `Uninstaller.exe` are not blocked |
| `PDFStunner` | `PDFStunner.exe` and `pdfstunner.com` |
| `FreePDFPlus` | `FreePDFPlus.exe` / `free-pdf-plus.exe` in `%AppData%\Roaming\PDFPlus` |

```powershell
.\Invoke-PupRemnantCleanup.ps1 -List
.\Invoke-PupRemnantCleanup.ps1                  # all catalog families; what's on the host
.\Invoke-PupRemnantCleanup.ps1 -Name AskToolbar # one family
.\Invoke-PupRemnantCleanup.ps1 -Remove          # delete every present family
```

To add a family: copy a hashtable in `Get-PupCatalog`, change `Id` / paths / regexes. Keep patterns specific — do not use a vendor-generic word (`PDF`, `Update`, `Search`) that hits unrelated software. Domain matches need a lookbehind (`(?<![A-Za-z0-9])ask\.com`) so a site like `hydroflask.com` is not flagged. `FolderNameMatch` / `LooseFileMatch` catch per-user AppData folders and leftover Downloads/Desktop/Startup installers.

## What it flags

| Type | Action on `-Remove` |
| --- | --- |
| Folders (Program Files, ProgramData, per-user AppData) | Delete |
| Scheduled tasks + leftover `System32\Tasks` files | Unregister / delete |
| Services | Stop + delete |
| Uninstall (ARP) keys | Delete |
| PUP registry roots + hijacked IE / policy values | Delete key or value |
| IE search scopes | Delete |
| Run / RunOnce values | Delete value |
| Matching processes (`updatetask`, etc.) | Stop |
| Chrome / Edge / Brave `Preferences`, Firefox `prefs.js` | Report only |
| Named AppData / Program Files folders (`FolderNameMatch`) | Delete |
| Leftover Downloads / Desktop / Startup installers (`LooseFileMatch`) | Delete file |

Prefer **elevated / Backstage** so every profile folder and loaded hive is visible.

## Install block

`Install-PupInstallBlock.ps1` stops the catalog programs from starting. It reads the literal `.exe` names in `LooseFileMatch` and `ProcessMatch`. When a person opens one, Windows shows a warning and does not run the program.

Scan lists the names. `-Enable` arms the block. `-Disable` removes only entries this script created. Re-run `-Enable` after adding a family. A renamed installer, an MSI started by `msiexec`, or a browser extension is not blocked. A legitimate program with the same file name is also stopped. EDR may alert on these block entries.

```powershell
.\Install-PupInstallBlock.ps1 -CheckOnly
.\Install-PupInstallBlock.ps1 -Enable
.\Install-PupInstallBlock.ps1 -Enable -Name FakePdfConverter
.\Install-PupInstallBlock.ps1 -Disable
```

The launcher entry is **PUP install block**. The cleanup script is still the tool for leftovers that are already installed.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean (or removal left nothing behind) |
| `2` | Remnants still present |
| `1` | Script error |

Full scan details and the findings table are written to `%ProgramData%\PupRemnantCleanup\Logs\` (last 30 logs kept). Stdout stays compact and ends with a `RESULT:` line so ScreenConnect / sc-batch wrappers that print the last 40 lines still fit under the 5,000-character cap. `Install-PupInstallBlock.ps1` uses `%ProgramData%\PupInstallBlock\Logs\` the same way.

## Parameters

| Parameter | Meaning |
| --- | --- |
| _(none)_ | Dry-run every catalog family; report what is present |
| `-Name AskToolbar` | One family (`-Id` / `-Product` aliases; comma-separated for several) |
| `-All` | Every catalog family (same as omitting `-Name`) |
| `-List` | Print ids |
| `-Remove` / `-Remediate` | Delete removable findings for the selected families, then re-scan |
| `-CheckOnly` | Force dry-run |
| `-Json` | JSON summary after the log |
| `-NoExit` / `-Exit` | Host lifecycle for Backstage vs Commands |

## ScreenConnect

See [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1). Prefer elevated / Backstage. Or use ScToolLauncher (**IR / forensics** → PUP remnant cleanup).

## Requirements

- Windows PowerShell **5.1+** or PowerShell **7+**
- Outbound HTTPS to `api.github.com` when bootstrapping from GitHub
