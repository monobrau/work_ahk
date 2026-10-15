# Work Shortcuts

IT support automation: email and ticket text expansion, quick lookups, and Keeper Fill for typing logins from a Keeper vault. It runs on Windows with AutoHotkey v2 and on Linux (Fedora / KDE / Wayland) as a Python daemon, from one shared `config.ini`.

## Install on Windows

Needs [AutoHotkey v2.0+](https://www.autohotkey.com/) on Windows 10/11.

Quickest: double-click `install-windows.cmd` in the repo. It installs AutoHotkey and Python with winget if they are missing, installs the Python packages, asks for your name and emails to create `config.ini`, adds a Startup shortcut, and starts the script, which then opens Keeper Fill Setup. Safe to run again.

To do it by hand:

1. Clone this repo.
2. Copy `config.ini.example` to `config.ini` and fill in your emails, paths, URLs, and name. `config.ini` is gitignored; never commit it.
3. Run `main.ahk`. To start it at login, put a shortcut to it in `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`.
4. To edit hotstrings, install Python 3 and run `pip install -r linux\requirements-windows.txt`, then choose **Edit Hotstrings…** in the tray menu.

## Install on Linux

See [`linux/README.md`](linux/README.md). For a one-step install, run `./linux/bin/install-fedora.sh` on Fedora or `./linux/bin/install-omarchy.sh` on Arch / Omarchy.

```bash
cd linux
./bin/install-systemd-user.sh    # daemon and config GUI as user services
# config GUI: http://127.0.0.1:17865/
```

## Keeper Fill

Search a Keeper vault and type a login, password, or two-factor code into the focused window. It works on both platforms; setup and usage are in [`linux/README.md`](linux/README.md#keeper-fill). On Windows, `main.ahk` opens a setup window the first time. Hotkeys are `Ctrl+Alt+Shift` + `K` search, `M` matching record, `L` login, `P` password, `T` two-factor code, `Space` the clipboard (or the paste box when Use box is ticked), `D` Ctrl+Alt+Del in ScreenConnect, `H` hide or show the panel.

## Configuration

`config.ini` sections:

```ini
[Emails]
soc=soc@example.com
personal_riverrun=your_email@example.com
personal_gmail=your_email@gmail.com

[Paths]
general_folder=H:\OneDrive - Your Company\General
ahk_folder=H:\OneDrive - Your Company\Documents\AutoHotkey

[URLs]
soc_dashboard=https://dashboard.skoutsecure.com
connectwise_base=https://your-connectwise-instance.com/...

[User]
full_name=Your Full Name
first_name=Your First Name

[Settings]
offline_threshold=21
tooltip_short=2000
tooltip_medium=3000
tooltip_long=5000
```

`config.ini.example` also documents the `[Keeper]` options.

## Hotkeys

| Hotkey | Action |
|--------|--------|
| `Ctrl+Shift+S` | Open the SOC ticket (Barracuda XDR) or dashboard |
| `Ctrl+Shift+C` | Open a ConnectWise ticket |
| `Ctrl+Shift+I` | Look up an IP on AbuseIPDB |
| `Ctrl+Shift+`` ` | Search a CVE on NVD |
| `Ctrl+Alt+S` | Subnet calculator (CIDR, or IP and mask; uses the clipboard if it looks valid) |
| `Ctrl+Alt+Shift+G` | Open the general folder |
| `Ctrl+Alt+Shift+A` | Open the AutoHotkey folder |
| `Ctrl+Shift+H` | Show the searchable shortcut reference (also `Ctrl+Shift+/`, and the tray menu) |

Windows registers these from `hotkeys.json` (Hotkeys tab in Edit Hotstrings). A save applies within a couple of seconds. `Ctrl+Alt+E` (Exchange Online) is in that list and turned off. `Ctrl+Alt+S` (subnet calculator) stays in the script.

## Hotstrings

Type the shortcut and it expands. Windows and Linux share one list, defaulting to `linux/data/hotstrings.json` and `phrase_banks.json`. Add, edit, or delete them in the **Edit Hotstrings…** web page (tray menu, http://127.0.0.1:17865/). Each machine keeps its own copy in `%LOCALAPPDATA%\WorkShortcuts`, and AutoHotkey reloads it within a couple of seconds of a save. `:mirror` and `:outlookmsg` drive other windows, so they stay as AutoHotkey code and show read-only in the editor.

| Shortcut | Expands to |
|----------|------------|
| `::soc` `::work` `::gmail` `::sup` `::lic` | SOC, your work email, your Gmail, support, and licensing. The work and Gmail addresses come from `config.ini` |
| `::hi` / `::bye` | Time-appropriate greeting / sign-off (with a weekend wish on Fridays) |
| `::sa` `::st` `::sf` | SOC authorized activity, true positive, and false positive responses |
| `::dscan` | Form for CHKDSK, SFC, and DISM results; copies a formatted report to the clipboard |
| `::hptpnote` `::cwcert` `::dellrem` `::sctempnote` `::scgponote` | Ticket notes: HP Touchpoint, ConnectWise revoked cert, and Dell SARemediation false positives; ScreenConnect temp cleanup and GPO finder runs |
| `::hptpdel` `::sctempdel` `::scgporun` | Paste the matching cleanup or finder script into the ScreenConnect command console |
| `::sched` | Scheduling request form (urgency, time, remote or onsite, engineers, participants, downtime) |
| `::sfc` `::dism` `::chkscan` | System File Checker, DISM repair, and full disk check commands |
| `::psone` | PowerShell command that bypasses the execution policy |
| `::ntpconfig` | NTP server configuration script |
| `::ip` | Your public IP |
| `::date` / `@iso` | Current date and time / ISO date |
| `::phshnote` | Phishing education template |
| `::mobilegeo` | Why mobile IP geolocation is inaccurate |

## Files

```
main.ahk                 entry point
config.ini               your settings (gitignored)
config.ini.example       settings template
lib/
  config.ahk             loads config.ini
  utilities.ahk          shared helpers
  hotstrings.ahk         loads the shared hotstrings, forms, and Edit Hotstrings
  email_shortcuts.ahk    :mirror (Teams GIF search)
  ticket_responses.ahk   :outlookmsg
  system_tools.ahk       what the shared hotkeys do
  hotkeys.ahk            registers hotkeys.json on Windows
  subnet_calc.ahk        subnet calculator
  keeper_fill.ahk        Keeper Fill commands and setup window
linux/                   Python port and Keeper Fill daemon
```

## Troubleshooting

- **"Configuration file not found":** copy `config.ini.example` to `config.ini` next to `main.ahk`.
- **Folder paths do not open:** check the paths in `config.ini`. The script falls back to OneDrive, Documents, and profile folders.
- **Shortcuts do not expand:** check the tray icon to confirm the script is running, and try Notepad first, since some apps block hotstrings. Saved hotstring edits load on their own; after editing `.ahk` files, reload from the tray menu.
- **Hotkeys do nothing:** another app may own the combination. Try a different program.
- **IP lookup says "Error":** check your connection and firewall, open https://api.ipify.org in a browser, and raise the timeout in `config.ini` under `[API]`.
- **More detail:** add `#Warn All` after the `#Requires` line in `main.ahk` and reload.

## License

For personal and internal use. Respect company policies and API terms.

, Your Company.
