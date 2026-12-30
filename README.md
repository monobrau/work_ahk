# Work Shortcuts

IT support automation: email and ticket text expansion, one-key lookups, and Keeper Fill for typing logins from a Keeper vault. It runs on Windows with AutoHotkey v2 and on Linux (Fedora / KDE Plasma, and Arch / Omarchy) as a Python daemon, from one shared `config.ini`.

## What you get

- **Hotstrings:** type a short trigger such as `:hi` or `:sa` and it expands into an email address, a greeting, a ticket response, or a form. Windows and Linux share one list that you edit in a web page.
- **Lookup hotkeys:** open a SOC or ConnectWise ticket, look up an IP on AbuseIPDB or a CVE on NVD, and open your General and AutoHotkey folders, each with one key combination.
- **Keeper Fill:** search your Keeper vault and type a login, password, or two-factor code into the focused window, including inside ScreenConnect. Values are typed as keystrokes and never copied to the clipboard or written to disk.
- **SC Tool Launcher:** `Ctrl+Alt+Shift+S` copies a ScreenConnect command. On Windows that is `ScToolLauncher/ScToolLauncher.ahk` (start `ScToolLauncher.cmd`). On Linux, Work Shortcuts reads the same catalog. The scripts those commands download are in this repo. For vendor CVE / bulletin remediations (catalog Id vs standalone Check/Repair), see [docs/VULN-RESPONSE.md](docs/VULN-RESPONSE.md).
- **Settings page:** a local web page for hotstrings, hotkeys, phrase banks, and `config.ini` (Linux also shows shortcut conflicts).
- **Update check:** Keeper Fill looks for new versions of this repo in the background and can install them from its tray menu.

## Get started

Whichever system you use, you need:

- **Your Keeper account and your phone.** The first sign-in needs a browser and an approval on your phone.
- **No Git required for a normal install.** Each installer can download `main` over HTTPS into the install folder (`~/.local/share/workshortcuts` on Fedora and Omarchy, `%LOCALAPPDATA%\WorkShortcuts\app` on Windows). Updates replace that copy from a tarball. A local git checkout still works the same as before if you prefer to clone and edit.

Every installer is safe to run again.

### Windows 10 / 11

**Quickest (no clone, no Git):** in PowerShell, run:

```powershell
irm https://raw.githubusercontent.com/monobrau/work_ahk/main/install-windows.ps1 | iex
```

**From a checkout:** clone the repo if you want a local copy for editing, then double-click **`install-windows.cmd`** (or run `install-windows.ps1` with PowerShell). Git is only required for that checkout path.

Either path:

- installs AutoHotkey v2 and Python 3 with winget if they are missing,
- copies the app to `%LOCALAPPDATA%\WorkShortcuts\app` and keeps `config.ini` beside that folder,
- installs the Python packages (Keeper Fill and the hotstring editor),
- asks for your full name, your work email, and your Keeper sign-in email, then creates `config.ini` if needed,
- adds **Work Shortcuts** and **Keeper Fill** to your Startup folder so each starts at login from the installed copy (and remaps any old Startup shortcuts that still pointed at the checkout, including SC Tool Launcher),
- adds **Keeper Fill** to the Start menu, and
- starts both. They are separate apps and share `config.ini`.

A few seconds later the **Keeper Fill Setup** window opens. Follow [Sign in to Keeper](#sign-in-to-keeper-all-systems) below, then [check that it works](#check-that-it-works).

**If this PC still starts from the git checkout** (for example `C:\Git\work_ahk`) and Keeper Fill update fails with "Local changes are in the way", run `install-windows.cmd` again. That migrates Startup shortcuts to the installed copy without wiping `%LOCALAPPDATA%\WorkShortcuts\config.ini`. Do not put checkout paths in Startup by hand.

### Fedora (KDE Plasma, Wayland)

**Quickest (no clone, no Git):** as your normal user, not root:

```bash
curl -fsSL https://raw.githubusercontent.com/monobrau/work_ahk/main/linux/bin/install-fedora.sh | bash
```

**From a checkout:** clone the repo if you want a local copy, then run `./linux/bin/install-fedora.sh`.

Either path asks for your password once, then:

- installs the system packages, adds you to the `input` group, and sets up `/dev/uinput` so the daemon can read the keyboard and type,
- installs the Python packages,
- asks for your full name, your work email, and your Keeper sign-in email, then creates `config.ini`, and
- installs and starts Work Shortcuts, the settings page, and Keeper Fill as separate systemd user services, adds **Keeper Fill** to the application menu, then offers Keeper Fill setup.

**Log out and back in once.** The new `input` group only applies to a new session, so hotkeys and hotstrings will not work until you do. Sign in to Keeper (if you skipped it at the end of the installer, run `./linux/bin/setup-keeper.sh` from a checkout or choose **Keeper setup…** from the tray icon). See [Sign in to Keeper](#sign-in-to-keeper-all-systems), then [check that it works](#check-that-it-works).

### Arch / Omarchy (Hyprland)

**Quickest (no clone, no Git):** as your normal user, not root:

```bash
curl -fsSL https://raw.githubusercontent.com/monobrau/work_ahk/main/linux/bin/install-omarchy.sh | bash
```

**From a checkout:** clone the repo if you want a local copy, then run `./linux/bin/install-omarchy.sh`.

Either path asks for your password once, then does the same as the Fedora installer (using pacman), and also adds window rules to `~/.config/hypr/hyprland.lua` so the Keeper panel floats on every workspace without taking focus. It backs the file up first and puts it back if Hyprland rejects the rules. **Log out and back in once** for the `input` group, sign in to Keeper, then [check that it works](#check-that-it-works).

### Linux extras

- **Ctrl+Alt+Del in ScreenConnect** (the `D` hotkey) presses the Java viewer's own menu item, so it needs a JDK, not only a Java runtime. Install one: `sudo pacman -S jdk-openjdk` on Arch, or `sudo dnf install java-latest-openjdk-devel` on Fedora. The first use builds a small helper into `~/.cache/workshortcuts`.
- **Running without the services:** `./linux/bin/run-daemon.sh` for hotkeys and hotstrings, `./linux/bin/run-keeper.sh` for Keeper Fill (add `-v` for verbose output), and `./linux/bin/run-gui.sh` for the settings page.
- **Logs:** `journalctl --user -u workshortcuts.service -f` and `journalctl --user -u keeper-fill.service -f`.
- Everything else about Linux, including the settings page, is in [`linux/README.md`](linux/README.md).

### Sign in to Keeper (all systems)

The **Keeper Fill Setup** window opens by itself while Keeper is not signed in (on Linux it also opens from the tray icon, **Keeper setup…**, or `./linux/bin/setup-keeper.sh`).

1. Click **Set up Keeper Fill**. It installs anything still missing, confirms your Keeper email, and starts the sign-in.
2. In the browser that opens, sign in and click **Copy login token** once.
3. Approve the newest push on your phone. Ignore older ones from earlier attempts.
4. A new computer also needs device approval. Approve it in the Keeper app, or ask a Keeper admin to approve it under Admin Console → Devices. Keeper also emails an approval link after about a minute.

Each step turns green when done, and the window finishes by itself. It turns on Keeper's persistent login (30 days) so a restart does not normally ask again. If Keeper does get signed out later, you get a notification: click it, or choose **Sign in to Keeper** from the tray icon. Master-password, SMS, and security-key logins are not automated; use `keeper login` in a terminal for those.

### Check that it works

1. **Hotstrings:** click into a text field (Notepad, a ticket note, a browser box) and type `:hi`. It should turn into a greeting.
2. **Keeper Fill:** press `Ctrl+Alt+Shift+K`. The search window opens with the cursor in the search box. Type part of a record name, choose it, and the fill panel opens.
3. **Settings:** open http://127.0.0.1:17865/ (Linux), or choose **Edit Hotstrings…** from the tray icon (Windows).

If something does nothing, see [Troubleshooting](#troubleshooting).

## Using it

### Hotstrings

Type the trigger and it expands. Windows and Linux share one list, defaulting to `linux/data/hotstrings.json` and `phrase_banks.json`. Triggers start with a colon, the same on both systems: type `:soc`, not `soc`. The exceptions are `@iso` and `ntpconfig`. `[Hotstrings] trigger` in `config.ini` (the Config tab) can replace that leading colon with one other character on either system. Add, edit, or delete them in the settings web page (**Edit Hotstrings…** in the Windows tray menu, or http://127.0.0.1:17865/ on Linux). Each machine keeps its own copy (`%LOCALAPPDATA%\WorkShortcuts` on Windows, `~/.config/workshortcuts` on Linux), so edits never change the repo, and a saved edit takes effect within a couple of seconds. `:mirror` and `:outlookmsg` drive other windows, so they stay as AutoHotkey code and show read-only in the editor.

| Shortcut | Expands to |
|----------|------------|
| `:soc` `:work` `:gmail` `:sup` `:lic` | SOC, your work email, your Gmail, support, and licensing. The work and Gmail addresses come from `config.ini` |
| `:hi` / `:bye` | Time-appropriate greeting / sign-off (with a weekend wish on Fridays) |
| `:sa` `:st` `:sf` | SOC authorized activity, true positive, and false positive responses |
| `:dscan` | Form for CHKDSK, SFC, and DISM results; copies a formatted report to the clipboard |
| `:hptpnote` `:cwcert` `:dellrem` `:delltech` `:sctempnote` `:scgponote` | Ticket notes: HP Touchpoint, ConnectWise revoked cert, Dell SARemediation, and Dell TechHub false positives; ScreenConnect temp cleanup and GPO finder runs |
| `:hptpdel` `:sctempdel` `:scgporun` | Paste the matching cleanup or finder script into the ScreenConnect command console |
| `:sched` | Scheduling request form (urgency, time, remote or onsite, engineers, participants, downtime) |
| `:sfc` `:dism` `:chkscan` | System File Checker, DISM repair, and full disk check commands |
| `:psone` | PowerShell command that bypasses the execution policy |
| `ntpconfig` | NTP server configuration script |
| `:ip` | Your public IP |
| `:date` / `@iso` | Current date and time / ISO date |
| `:phshnote` | Phishing education template |
| `:mobilegeo` | Why mobile IP geolocation is inaccurate |

### Lookup and folder hotkeys

| Hotkey | Action | Where |
|--------|--------|-------|
| `Ctrl+Shift+S` | Open the SOC ticket (Barracuda XDR) or dashboard | both |
| `Ctrl+Shift+C` | Open a ConnectWise ticket | both |
| `Ctrl+Shift+I` | Look up an IP on AbuseIPDB | both |
| `Ctrl+Shift+`` ` | Search a CVE on NVD | both |
| `Ctrl+Alt+Shift+G` | Open the general folder | both |
| `Ctrl+Alt+Shift+A` | Open the AutoHotkey folder | both |
| `Ctrl+Alt+S` | Subnet calculator (CIDR, or IP and mask; uses the clipboard if it looks valid) | Windows |
| `Ctrl+Alt+E` | Start PowerShell with Connect-ExchangeOnline | Linux |
| `Ctrl+Shift+H` | Searchable shortcut reference (also in the tray menu) | Windows |
| `Ctrl+Shift+/` | Shortcut help | Linux |

On Linux, change any of these in the settings page's **Hotkeys** tab.

### Keeper Fill

A gold shield sits in the system tray. Click it to show the fill panel (or search, if no record is open); right-click it for the menu.

**The usual routine:**

1. Press `Ctrl+Alt+Shift+K` and search. Results show the client folder, the record title, and the login, in three colors. Folder names are searchable, so `contoso firewall` finds records filed under that client.
2. Choose a record. The fill panel opens and stays on top without taking focus from the app you are filling.
3. Click into the username or password field first, including inside ScreenConnect, then press a fill key.

| Hotkey | Action |
|--------|--------|
| `Ctrl+Alt+Shift+K` | Show or hide search. The last search stays, with its text selected |
| `Ctrl+Alt+Shift+M` | Open the panel for the record matching the focused window |
| `Ctrl+Alt+Shift+L` | Type the login |
| `Ctrl+Alt+Shift+P` | Type the password |
| `Ctrl+Alt+Shift+T` | Type the current two-factor code |
| `Ctrl+Alt+Shift+W` | Type the website address |
| `Ctrl+Alt+Shift+Space` | Type what is on the clipboard. With **Use box** ticked (in the panel or the search window; unticked at every start) it types the paste box text instead, up to 4000 characters |
| `Ctrl+Alt+Shift+H` | Hide or show the fill panel. The open record stays |
| `Ctrl+Alt+Shift+D` | Ctrl+Alt+Del in the focused ScreenConnect session |

Paste is `Space` on both systems. On Linux the daemon cannot swallow a key, so `V` would also paste in the app behind.

More you can do:

- **History:** in the panel, **History** lists earlier login, password, and token sets with the date and what changed. Click one to type those values instead. The vault is never changed. Pick **Current** to switch back.
- **Edit and create:** the panel can edit a record, and the tray menu has **New record…**.
- **Matching:** on a record, add a **Native App Filler** field with an application title and an auto-type sequence, and `Ctrl+Alt+Shift+M` finds it by the focused window.
- **Saved search copy:** the titles, folders, usernames, and non-secret field text are saved to `~/.config/workshortcuts/keeper_index.json` on Linux (readable only by you), so search works right after a restart while the vault reloads. It never holds passwords, two-factor secrets, or macros. Delete the file to turn it off.

**Safety checks:** if another window takes focus while typing, typing stops and a notification says so. If a value has a character the keyboard path cannot type, nothing is typed at all, so you never get a partial password. After 5 idle minutes the open record is dropped and the panel hides.

**The tray menu** has search, new record, show panel, **Sign in to Keeper**, **Keeper setup…**, **SC Tool Launcher enabled** (remembered; untick to stop the launcher and ignore `Ctrl+Alt+Shift+S`), **SC Tool Launcher** (same show/hide as `Ctrl+Alt+Shift+S`; greyed out when disabled), a link to the Work Shortcuts settings page, **Restart Keeper Fill**, **Quit**, and the update items below. Quit and Restart affect Keeper Fill only. Work Shortcuts has its own tray menu on Windows and its own systemd service on Linux.

### Keeping it up to date

When this copy can see GitHub, Keeper Fill checks for new commits a minute after it starts and then every 6 hours. The check only looks; it never changes your files, never prompts for a password, and stays quiet when offline. A tray notice appears once for each new upstream commit that changes **local app code**. The tray menu has:

- **Check for updates:** ticked by default and remembered. Untick it to stop the periodic checks.
- **Check for updates now:** checks immediately and always answers.
- **Update now (N new):** shown only when an update is waiting. After you confirm, it downloads that commit as a tarball and replaces the installed copy (tracking `main`). Settings stay in `~/.config/workshortcuts` or `%LOCALAPPDATA%\WorkShortcuts`. The private git cache force-fetches so a rewritten remote history does not break "Check for updates". Installed copies prefer `git` when present, then the GitHub CLI (`gh`), then plain HTTPS against GitHub's public API when neither is installed. Windows waits until Keeper Fill and Work Shortcuts have exited, then swaps the folder (rename with retries, then a mirror-copy fallback if a handle still blocks rename); steps are appended to `%LOCALAPPDATA%\WorkShortcuts\keeper.log`. If a staged `app.next` was left behind, the next Keeper Fill start finishes that swap. An update is refused when this copy has commits the remote lacks. A checkout you are editing, rather than the installed copy, still fast-forwards with `git pull --ff-only` and is refused while tracked files have local changes — run the installer so the apps use the installed copy instead.

**What counts as a local update:** installed copies compare `install.json` sha to `origin/main` and only offer **Update now** when a changed path is something the running apps load from disk. That allowlist lives in `linux/workshortcuts/updatecheck.py` as `LOCAL_UPDATE_PATHS` (with `LOCAL_UPDATE_PATH_DENYLIST` for rare exceptions): `main.ahk`, `keeper.ahk`, `lib/`, `linux/workshortcuts/`, `linux/gui/`, `ScToolLauncher/` (catalog is embedded in the launcher), `install-windows.*`, `config.ini.example`, `linux/requirements*.txt`, and `VulnSoftwareUpdate/Update-VulnSoftware.ps1` (for the launcher "catalog last updated" reminder). Script folders such as `NemesIIS/`, `DotNetUpdate/`, and other SC remediation trees are fetched from GitHub raw at run time, so merges that only touch those paths set `last_checked_sha` quietly (installed `sha` unchanged) and do not nag or restart anything. ScreenConnect / Automate command files under those trees are not read from the install folder.

After the update, Linux restarts Keeper Fill and Work Shortcuts when those services are installed; without them, restart each app yourself. Windows restarts both. A folder that is neither an install nor a git checkout gets none of these menu items.

## Configuration

`config.ini` is created by the installers and is gitignored. Edit it with **Open Config File** in the Windows tray menu, or in the **Config** tab of the Linux settings page. Sections:

```ini
[Emails]
soc=soc@example.com
personal_riverrun=your_email@example.com
personal_gmail=your_email@gmail.com
; Semicolon-separated addresses for the vulnerability follow-up CC list.
cc_choices=billing@example.com;projects@example.com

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

`config.ini.example` also documents the `[Keeper]` options: typing speed, the focus guard, and the sign-in email.

## Files

```
main.ahk                 Work Shortcuts (hotstrings and ticket hotkeys)
keeper.ahk               Keeper Fill (vault, panel, its own hotkeys)
ScToolLauncher.cmd       start the ScreenConnect tool launcher (AutoHotkey v2)
ScToolLauncher/          Windows launcher and the catalog Linux reads
install-windows.cmd      one-step Windows install (runs install-windows.ps1; also `irm … | iex`)
config.ini               your settings (gitignored)
config.ini.example       settings template
docs/VULN-RESPONSE.md    Maintainer guide: catalog Id vs standalone remediation, launcher wiring, live testing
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
linux/                   Python daemon, Keeper Fill, settings page, Linux installers
NemesIIS/                NemesIIS suite v1.3.8: Check + Repair for CVE-2026-105519 / CVE-2026-142748 / iis2bleed (ScreenConnect + ConnectWise Automate; Server 2016/2019/2022/2025; see NemesIIS/README.md and NemesIIS/AUTOMATE.md)
DotNetUpdate/            .NET Framework + .NET 6+ security patcher (v1.3.8; used by NemesIIS -FrameworkOnly)
WindowsUpdatePrep/       OS-aware Windows Server 2016-2025 update prep (SSU, WU reset, cache, WinSxS) before normal patching
```

## Troubleshooting

- **"Configuration file not found":** the installed app reads `~/.config/workshortcuts/config.ini` on Linux and `%LOCALAPPDATA%\WorkShortcuts\config.ini` on Windows. A checkout reads `config.ini` next to `main.ahk`. Copy `config.ini.example` there and fill it in. An update does not replace that file.
- **"Local changes are in the way" on Keeper Fill update:** the running app is still the git checkout. On Windows, run `install-windows.cmd` from the repo so Startup points at `%LOCALAPPDATA%\WorkShortcuts\app`. On Linux, re-run `./linux/bin/install-fedora.sh` or `./linux/bin/install-omarchy.sh`. Edits in the checkout no longer block updates once the apps run from the installed copy.
- **Linux update check stuck after a force-push / rewritten history:** delete `~/.cache/workshortcuts/source.git` if an older build left it wedged, then use **Check for updates** again. Current builds force-fetch that cache automatically.
- **Folder paths do not open:** check the paths in `config.ini`. The script falls back to OneDrive, Documents, and profile folders.
- **Shortcuts do not expand:** confirm Work Shortcuts is running (Windows: the tray icon; Linux: `systemctl --user status workshortcuts.service`), and try Notepad first, since some apps block hotstrings. Saved hotstring edits load on their own; after editing `.ahk` files, reload from the tray menu.
- **Linux: nothing happens at all:** you probably have not logged out and back in since the install, so the `input` group is not active. Run `./linux/bin/smoke-test-env.sh` to check keyboard and `/dev/uinput` access.
- **Hotkeys do nothing:** another app may own the combination. Try a different program.
- **Keeper says it is logged out:** click the notification, or choose **Sign in to Keeper** from the tray icon. Right after a start, Keeper takes up to a minute to connect; search uses the saved copy meanwhile.
- **Keeper Fill types nothing:** a notification says why. On Windows, an app running as administrator blocks typing unless Keeper Fill does too.
- **Ctrl+Alt+Del in ScreenConnect does nothing on Linux:** you need a JDK (see [Linux extras](#linux-extras)); `journalctl` shows the reason.
- **IP lookup says "Error":** check your connection and firewall, open https://api.ipify.org in a browser, and raise the timeout in `config.ini` under `[API]`.
- **More detail:** on Windows, add `#Warn All` after the `#Requires` line in `main.ahk` and reload. Keeper Fill's log is `%LOCALAPPDATA%\WorkShortcuts\keeper.log` on Windows and `journalctl --user -u keeper-fill.service` on Linux.

## License

For personal and internal use. Respect company policies and API terms.
