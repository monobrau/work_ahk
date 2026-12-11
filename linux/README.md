# Work Shortcuts: Linux

Python port of the AutoHotkey Work Shortcuts tool for Wayland on Fedora / KDE Plasma and Arch / Omarchy (Hyprland).

For the recommended install on each system and an overview of using the app, start with the [main README](../README.md#get-started). This file is the Linux reference.

- **Daemon:** reads the keyboard with `evdev` and types with `/dev/uinput`.
- **Config GUI:** a local web app for hotstrings, hotkeys, phrase banks, `config.ini`, and the Claude API key. It also shows shortcut conflicts.
- **Seed data:** mirrors the AHK triggers, including the leading `:` (type `:work`, not `work`).

## Setup

Quickest on Fedora (no clone, no Git):

```bash
curl -fsSL https://raw.githubusercontent.com/monobrau/work_ahk/main/linux/bin/install-fedora.sh | bash
```

From a checkout, run `./linux/bin/install-fedora.sh` instead. Either path does packages and keyboard access (asks for sudo), Python packages, `config.ini` (asks for your name and emails), the services, and Keeper Fill setup. Then log out and back in once.

To do it by hand, run these from the repo's `linux/` folder.

1. Give yourself keyboard access, then log out and back in:
   ```bash
   sudo usermod -aG input "$USER"
   ```
2. Check the environment (needs the `input` group and a writable `/dev/uinput`):
   ```bash
   chmod +x bin/*.sh
   ./bin/smoke-test-env.sh
   ```
3. Create the config, then edit your emails, URLs, and name:
   ```bash
   cp -n ../config.ini.example ../config.ini
   ```
4. Install any missing Python packages:
   ```bash
   python3 -m pip install --user -r requirements.txt
   ```
5. Install the daemon and the config GUI as user services. At the end it offers [Keeper Fill setup](#set-up-keeper-fill) if you are in a terminal:
   ```bash
   ./bin/install-systemd-user.sh
   ```

### Arch / Omarchy

Quickest (no clone, no Git):

```bash
curl -fsSL https://raw.githubusercontent.com/monobrau/work_ahk/main/linux/bin/install-omarchy.sh | bash
```

From a checkout, run `./linux/bin/install-omarchy.sh` instead. Either path does packages (asks for sudo), `config.ini` (asks for your name and emails), the services, Keeper Fill setup, and the Hyprland window rules. Then log out and back in once.

To do it by hand: instead of steps 1, 2 and 4, run `./bin/install-arch-deps.sh` once. It installs the packages with pacman, adds you to `input`, and sets up `/dev/uinput`. Log out and back in afterwards. Then do steps 3 and 5; Keeper Fill installs the rest with pip.

Add these to `~/.config/hypr/hyprland.lua` so the Keeper panel floats on every workspace without taking focus (check with `hyprctl reload && hyprctl configerrors`):

```lua
o.window(
  { title = "^Keeper Fill$" },
  { float = true, pin = true, no_initial_focus = true, move = { "monitor_w-window_w-24", "monitor_h-window_h-24" } }
)
o.window({ title = "^Keeper Fill — search$" }, { float = true, center = true })
o.window({ title = "^Keeper Fill Setup$" }, { float = true, center = true, size = { 760, 720 } })
o.window(
  { class = "^WorkShortcutsDialog$" },
  { float = true, pin = true, center = true, focus_on_activate = true, max_size = { 720, 640 } }
)
```

The config GUI is at http://127.0.0.1:17865/. Logs: `journalctl --user -u workshortcuts.service -f`.

To run without the services: `./bin/run-daemon.sh` (add `-v` for verbose) and `./bin/run-gui.sh`.

The daemon reads local USB keyboards with `evdev` and xrdp/X11 sessions with the X RECORD extension. Over RDP, expansions paste through the X11 clipboard.

## Triggers

Most hotstring triggers include a leading colon. The GUI saves that colon; `[Hotstrings] trigger` in `config.ini` can replace it with one other character when you type, on Linux and on Windows. A trigger added here works on both. The same character is used for a local keyboard and for an X11 session.

| Type | Expansion |
|------|-----------|
| `:work` | your work email from config (`personal_riverrun`) |
| `:soc` | SOC email |
| `:hi` | time-aware greeting |
| `:sa` | SOC authorized response (with notes) |
| `:dscan` | disk scan form |
| `@iso` | ISO date (exception: `@` prefix) |
| `ntpconfig` | NTP script (exception: no colon) |

## Keeper Fill

Types a login, password, or two-factor code from your Keeper vault into the focused window. Values are typed as keystrokes, never copied to the clipboard or written to disk. It is the same on Windows (see [below](#keeper-fill-on-windows)).

### Set up Keeper Fill

A **Keeper Fill Setup** window opens when the daemon starts on a machine that was never set up. You can also open it from the tray menu (**Keeper setup…**) or with `./bin/setup-keeper.sh` (`--terminal` for text mode).

1. Click **Set up Keeper Fill**. It installs Keeper Commander, `keepersdk`, and PySide6 if missing, asks for your Keeper email (saved as `[Keeper] email`, default `personal_riverrun`), then signs in.
2. In the browser, sign in and click **Copy login token** once.
3. Approve the newest push on your phone. Ignore older ones from earlier attempts.
4. A new computer also needs device approval. Approve it in the Keeper app, or ask a Keeper admin to approve it under Admin Console → Devices. Keeper also emails an approval link after about a minute.

Each step turns green when done. It waits for approval and finishes by itself. **Show details** has the log if it stalls. Untick "Open this window at startup" (`[Keeper] setup_prompt=0`) to stop it opening.

Sign-in details:
- The device is kept in `workshortcuts-sdk.json` next to Commander's config, so an approval that arrives late still counts on the next try.
- It turns on Keeper's persistent login with a 30-day timeout, so restarts do not ask again (unless an admin disabled that).
- Master password, SMS, and security-key logins are not automated. Use `keeper login` in a terminal.
- If Keeper is later logged out, the daemon shows a notification. Click it to sign in again.
- Commander 17.x and 18.x both work. Setup installs `keepercommander>=17.2,<19`.

### Hotkeys

| Hotkey | Action |
|--------|--------|
| `Ctrl+Alt+Shift+K` | Show or hide search. The last search stays, with its text selected |
| `Ctrl+Alt+Shift+M` | Open the panel for the record matching the focused window |
| `Ctrl+Alt+Shift+L` | Type the login |
| `Ctrl+Alt+Shift+P` | Type the password |
| `Ctrl+Alt+Shift+T` | Type the current two-factor code |
| `Ctrl+Alt+Shift+W` | Type the website address |
| `Ctrl+Alt+Shift+Space` | Type what is on the clipboard. With **Use box** ticked (in the panel or the search window; unticked at every start), type the paste box text instead (kept across records until Keeper Fill restarts, never saved; Qt window only). Up to 4000 characters |
| `Ctrl+Alt+Shift+H` | Hide or show the fill panel. The open record stays (Qt window only) |
| `Ctrl+Alt+Shift+D` | Ctrl+Alt+Del in the focused ScreenConnect session (Windows: sent as ScreenConnect's `Ctrl+Alt+Home`; Linux: presses the Java viewer's own Ctrl+Alt+Del button, which needs a JDK) |

These use `Ctrl+Alt+Shift` so they are not also a browser or terminal shortcut. The chord is consumed before the focused window sees it: AutoHotkey on Windows, Hyprland on Omarchy, and KWin on Fedora. That matters in ScreenConnect: Chrome's system print dialog is Ctrl+Alt+P, and holding Shift as well does not stop it, so without this the guest's Chrome or Firefox opens print. These chords belong to Keeper Fill. The Work Shortcuts Hotkeys tab does not list them.

### Using it

A gold shield icon sits in the system tray. Click it to show the panel (or search if no record is open); right-click for search, the panel, setup, **SC Tool Launcher enabled**, **SC Tool Launcher**, and settings. **SC Tool Launcher enabled** is remembered in `~/.config/workshortcuts/sc_tool_launcher_enabled` (or `%LOCALAPPDATA%\WorkShortcuts\` on Windows); untick it to ignore `Ctrl+Alt+Shift+S` and grey out the show/hide item until you turn it back on. **SC Tool Launcher** is the same show/hide as that chord. **Keeper Fill** in the application menu (the KDE menu and the Omarchy launcher) starts it and opens search. The Windows Start menu entry does the same. The tray, search window, and panel are a Qt window (`workshortcuts/keeperqt.py`) started by Keeper Fill itself (`keeper-fill.service` on Linux, `keeper.ahk` on Windows). Work Shortcuts does not start them. On KDE the panel is an X11 window, so KWin keeps it on top without taking focus from the app you are filling. On Hyprland it is a Wayland window, which is what lets the tray icon join the bar. If PySide6 is missing, the older Tk popup is used instead, as in the xrdp session; it has no History or Hide.

- **Search:** results are grouped by client folder (the top-level shared folder), sub folder, then title, and show the folder path. Folder names are searchable, so `contoso firewall` finds records filed under that client.
- **Saved search copy:** after each vault refresh, the titles, folders, usernames, and non-secret field text are saved to `~/.config/workshortcuts/keeper_index.json` (readable only by you), so search works right after a restart while the vault reloads. It never holds passwords, two-factor secrets, or macros. Delete the file to turn it off.
- **History:** in the panel, **History** lists earlier login, password, and token sets with the date, who saved them, and what changed. Click one to type those values instead. The title, notes, and macros stay current, and the vault is never changed. Pick **Current** to switch back.
- **Matching:** on a record, add a **Native App Filler** field with an application title (comma-separated, matched against the window title or program name) and an auto-type sequence. Matching by screen text or OCR is not implemented.
- **Typing:** click the username or password field first, including inside ScreenConnect. Keystrokes go through as X11 key events with a short pause between characters and a longer one after Tab and Enter. Tune with `key_delay_ms`, `field_gap_ms`, and `focus_guard` under `[Keeper]` in `config.ini`.

### Updates

Keeper Fill checks this repo for new versions every 6 hours, and the tray menu can check now or install them. Turn the periodic check off with **Check for updates** in the tray menu. See [Keeping it up to date](../README.md#keeping-it-up-to-date).

### Safety checks

- **Focus guard:** the focused window is checked every few characters. If another window takes focus, typing stops and a notification says so. A `{DELAY:x}` macro step counts as a place where focus may change. Turn it off with `focus_guard=0`.
- **No partial passwords:** if a value has a character this keyboard path cannot type (for example `é` or `€`), nothing is typed and a notification gives the count, not the characters. Use the panel's Show button.
- **Loaded record:** once you open a credential, it stays loaded until you open another one — whether the fill panel is visible, covered by another window, or hidden. Ctrl+Alt+Shift+M keeps that selection instead of matching the window or opening search.

### Keeper Fill on Windows

The same vault, search, panel, history, and sign-in run on Windows. Keeper Fill is its own app: `keeper.ahk` owns the hotkeys, and Work Shortcuts does not start it.

1. Start `keeper.ahk` (the Start menu entry **Keeper Fill** does this). The **Keeper Fill Setup** window opens a few seconds later until setup is done. It installs Python 3 with `winget`, installs `linux\requirements-windows.txt`, saves your Keeper email, and signs in. Untick "Open this window at startup" (`[Keeper] setup_prompt=0`) if you do not use Keeper Fill.
2. `keeper.ahk` loads `lib\keeper_fill.ahk`, which starts the daemon (`python -m workshortcuts.keeper_win`) and binds the Keeper hotkeys. Each hotkey runs `python -m workshortcuts.keeper_win send <command>` over a named pipe protected by a key in `%LOCALAPPDATA%\WorkShortcuts`. Typing happens in the daemon, so passwords never pass through AutoHotkey.
3. The log is `%LOCALAPPDATA%\WorkShortcuts\keeper.log`. The tray icon has **Sign in to Keeper**, and sign-in alerts appear as tray messages.

Characters on the current keyboard layout are typed as real key presses, since some remote tools ignore synthetic Unicode; anything else is sent as Unicode. Windows blocks typing into windows that run as administrator unless the daemon does too; a notification says when nothing was typed.

## Claude AI

1. In the GUI, open **AI / Claude**, paste your Anthropic API key, and click **Save key** (stored in KWallet through `keyring`).
2. Edit an `ai`-type hotstring (for example `:sa`) and enable **Use live Claude**.

If the API call fails or times out, the daemon falls back to the hotstring's canned `fallback_template`.

## Conflicts

The **Conflicts** tab reports duplicate triggers or hotkey combos (blocking on save) and overlaps with KDE global shortcuts from `~/.config/kglobalshortcutsrc` (warnings).

## Tests

```bash
python3 run_tests.py
# or, with pytest: PYTHONPATH=. python3 -m pytest tests/ -q
```

## Layout

```
workshortcuts/   daemon package
gui/             FastAPI app and static UI
data/            default hotstrings.json, hotkeys.json, phrase_banks.json
bin/             run helpers, smoke test, systemd installer, Keeper setup
tests/
```

`../config.ini` (gitignored) is shared with the Windows side.

Each machine keeps its own hotstrings, hotkeys, and phrase banks in `~/.config/workshortcuts/`, so GUI edits never change the repo and `git pull` stays clean. The first run copies them from `data/`. Entries added to `data/` later are copied in once after a pull; an entry you changed or deleted on this machine is left as it is.
