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
# opens http://127.0.0.1:8765/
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
| `:ckr`   | your River Run email from config  |
| `:soc`   | SOC email                         |
| `:hi`    | time-aware greeting               |
| `:sa`    | SOC authorized response (+ notes) |
| `:scan`  | disk scan form                    |
| `@date`  | ISO date (exception: `@` prefix)  |
| `ntpconfig` | NTP script (exception: no colon)|

The GUI trigger field is the literal string you must type.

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
