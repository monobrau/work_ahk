# Work Shortcuts — Linux

Python port of the AutoHotkey Work Shortcuts tool for **Fedora / KDE Plasma / Wayland**.

- **Daemon** reads the keyboard via `evdev` and injects text via `/dev/uinput`
- **Web GUI** (local FastAPI app) edits hotstrings, hotkeys, phrase banks, `config.ini`, Claude API key, and shows shortcut conflicts
- **Seed data** mirrors the existing AHK triggers — including the literal leading `:` (type `:ckr`, not `ckr`)

## One-time setup

### 1. Keyboard read access

```bash
sudo usermod -aG input "$USER"
# then log out and back in (or reboot)
```

### 2. Verify environment

```bash
cd /home/cknospe/git/work_ahk/linux
chmod +x bin/*.sh
./bin/smoke-test-env.sh
```

You need:

- membership in the `input` group (keyboard read)
- writable `/dev/uinput` (usually already granted via Steam’s udev `uaccess` tag on this machine)

### 3. Config file

```bash
cd /home/cknospe/git/work_ahk
cp -n config.ini.example config.ini   # if needed
# edit emails / URLs / name
```

### 4. Python deps

Most are already present on Fedora 44. Install any missing ones:

```bash
python3 -m pip install --user -r requirements.txt
```

## Run

### Daemon (always-on automation)

```bash
./bin/run-daemon.sh
# or verbose:
./bin/run-daemon.sh -v
```

The daemon listens on local USB keyboards via `evdev` **and** on xrdp/X11 sessions via the X RECORD extension. Over RDP, expansions paste through the X11 clipboard (not `wl-copy`).

### Config GUI (on demand)

```bash
./bin/run-gui.sh
# opens http://127.0.0.1:17865/
```

## systemd user service (optional)

Edit paths in `workshortcuts.service` to match this checkout, then:

```bash
mkdir -p ~/.config/systemd/user
cp workshortcuts.service ~/.config/systemd/user/
# edit WorkingDirectory / PYTHONPATH / ExecStart if needed
systemctl --user daemon-reload
systemctl --user enable --now workshortcuts.service
journalctl --user -u workshortcuts.service -f
```

## Triggers (important)

Almost every hotstring trigger **includes a leading colon**. Examples:

| Type     | Expansion                         |
|----------|-----------------------------------|
| `:ckr`   | your work email from config  |
| `:soc`   | SOC email                         |
| `:hi`    | time-aware greeting               |
| `:sa`    | SOC authorized response (+ notes) |
| `:scan`  | disk scan form                    |
| `@date`  | ISO date (exception: `@` prefix)  |
| `ntpconfig` | NTP script (exception: no colon)|

The GUI trigger field is the literal string you must type.

## Keeper Fill

Desktop fill for the Keeper vault, modeled on KeeperFill for Apps on Windows. It uses the `keeper` CLI session you already have (`keeper login`). Passwords are typed into the focused window and are not copied to the clipboard or written to disk.

On a Keeper record, add a **Native App Filler** field: application title (comma-separated, matched against the window title or program name) and an auto-type sequence. Screen-text / OCR matching from the Windows app is not implemented.

| Hotkey | Action |
| --- | --- |
| `Ctrl+Alt+Shift+K` | Search the vault and open the always-on-top fill panel. |
| `Ctrl+Alt+Shift+M` | Open the fill panel for the matching record. |
| `Ctrl+Alt+Shift+L` | Type the login from the open panel. |
| `Ctrl+Alt+Shift+P` | Type the password. |
| `Ctrl+Alt+Shift+T` | Type the current two-factor code. |
| `Ctrl+Alt+Shift+H` | Hide or show the fill panel. The open record stays, so `L`/`P`/`T` still type it. The panel also has a **Hide** button. Qt window only, not the Tk fallback. |

A gold shield **Keeper Fill** icon sits in the system tray. Click it to show the fill panel (or search if no record is open); right-click for search, the panel, and settings. The tray, search window, and panel are a Qt window (`workshortcuts/keeperqt.py`) that the daemon starts and talks to over a pipe. The panel is an X11 window on the local XWayland display so KWin keeps it on top without it taking keyboard focus from the app you are filling. If PySide6 is missing or the window exits, the older Tk popup is used instead, which is also what the xrdp session uses.

Search results are grouped by client folder (the top-level shared folder), then sub folder, then title, and each result shows its folder path. Folder names are searchable too, so `contoso firewall` matches records filed under that client.

In the fill panel, **History** lists the earlier login, password, and token sets for the open record, with the date, who saved it, and what changed. Click one to switch the panel to it; the fill buttons and the `L`/`P`/`T` hotkeys then type those values, and the panel says which version is showing. The title, notes, and macros stay from the current record, and the vault is never changed. Pick **Current** to switch back. History is in the Qt panel only, not the Tk fallback.

These use `Ctrl+Alt+Shift` because the daemon does not swallow hotkeys, so the focused app also sees the keys. Plain `Ctrl+Shift+P/T/U/K/M` collide with browsers, Cursor, and Konsole. Change them in the GUI **Hotkeys** tab if needed.

Click the username or password field first, including inside a ScreenConnect session. Fills are typed as separate keystrokes so the ScreenConnect client can forward them to the Windows server. They are not pasted. The client on this machine is the Java ScreenConnect app, so those keystrokes are sent with X11 key events into that window, with a short pause between characters and a longer pause after Tab and Enter. Optional `[Keeper]` settings (`key_delay_ms`, `field_gap_ms`, `focus_guard`, `panel_idle_minutes`) live in `config.ini`.

Safety checks while typing:

- **Focus guard.** The focused window is checked every few characters and between steps. If another window takes focus, typing stops and a notification says so, so a password does not land in a chat window. A `{DELAY:x}` step in a macro counts as the place a macro waits for its next window, so focus may change there. Turn it off with `focus_guard=0`.
- **No partial passwords.** If a value has a character this keyboard path cannot type (for example `é` or `€`), nothing is typed and a notification gives the count, not the characters. Use the panel's Show button for that value.
- **Idle clear.** After `panel_idle_minutes` (default 5) without opening, filling, or switching a record, the open record is dropped, the panel's fields are emptied, and the panel hides. Use the search hotkey to open one again. This covers the Qt panel; the Tk fallback panel is not cleared.

First-time setup on Linux: `./bin/setup-keeper.sh` (also run at the end of `install-systemd-user.sh`) installs the Keeper packages, asks for your Keeper email (saved as `[Keeper] email` in `config.ini`), and signs in. Keeper Commander does not need to be set up first.

Keeper Commander has to be logged in. If it is not, the daemon shows a "Keeper is logged out" notification (when it starts, or when a Keeper hotkey finds no session). Click it to sign in with `[Keeper] email` (or `personal_riverrun` if that is empty): your browser opens, you finish SSO and click "Copy login token", and the daemon picks the token up from the clipboard, sends a Duo or Keeper push to your phone, and finishes when you approve it. If no push method is set up it asks for an authenticator code instead. On a new PC Keeper also asks to approve the device: the sign-in sends a Keeper push for that and, if it is not approved within a minute, has Keeper email an approval link. The device is kept in `workshortcuts-sdk.json` next to Commander's config, so an approval that arrives after a timeout still counts on the next try. After signing in it turns on Keeper's persistent login with a 30-day timeout, so the daemon reconnects without asking again (unless an administrator has turned that off). This sign-in uses the `keepersdk` package and saves the new session to Commander's config. Master password, SMS, and security-key logins are not automated; use `keeper login` in a terminal for those.

### Keeper Fill on Windows

The same vault, search, fill panel, history, and sign-in run on Windows, with AutoHotkey owning the hotkeys.

1. Start `main.ahk`. Until Keeper Fill is set up, a **Keeper Fill Setup** window opens a few seconds after it starts (and is always on the tray menu). Its steps, in order: install Python 3 (with `winget`), install the packages in `linux\requirements-windows.txt`, save your Keeper email, and sign in. Keeper Commander does not need to be set up first. Untick "Open this window at startup" (`[Keeper] setup_prompt=0`) if you do not use Keeper Fill.
2. `main.ahk` loads `lib\keeper_fill.ahk`, which starts the daemon (`python -m workshortcuts.keeper_win`) and binds the same `Ctrl+Alt+Shift+K/M/L/P/T/H` hotkeys. Each hotkey runs `python -m workshortcuts.keeper_win send <command>`, which tells the daemon over a named pipe protected by a key in `%LOCALAPPDATA%\WorkShortcuts`. Typing happens in the daemon, so passwords do not pass through AutoHotkey.
3. The daemon log is `%LOCALAPPDATA%\WorkShortcuts\keeper.log`. The tray icon has **Sign in to Keeper**, and sign-in alerts appear as tray messages.

Characters on the current keyboard layout are typed as real key presses (some remote tools ignore synthetic Unicode); anything else is sent as Unicode. Windows blocks typing into windows that run as administrator unless the daemon does too; in that case a notification says nothing was typed.

## Claude AI

1. Open the GUI → **AI / Claude**
2. Paste your Anthropic API key → **Save key** (stored in KWallet via `keyring`)
3. Edit an `ai`-type hotstring (e.g. `:sa`) and enable **Use live Claude**
4. If the API call fails or times out, the daemon falls back to the canned `fallback_template`

## Conflicts

The **Conflicts** tab reports:

- duplicate triggers / hotkey combos (blocking errors on save)
- overlaps with KDE global shortcuts from `~/.config/kglobalshortcutsrc` (warnings)

## Tests

```bash
cd /home/cknospe/git/work_ahk/linux
python3 run_tests.py
# or, if pytest is installed:
PYTHONPATH=. python3 -m pytest tests/ -q
```

## Layout

```
linux/
  workshortcuts/   # daemon package
  gui/             # FastAPI + static UI
  data/            # hotstrings.json, hotkeys.json, phrase_banks.json
  bin/             # run helpers + smoke test + systemd installer
  tests/
```

Shared with the Windows/AHK side: `../config.ini` (gitignored).
