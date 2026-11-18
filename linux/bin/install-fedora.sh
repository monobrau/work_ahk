#!/usr/bin/env bash
# One-step install for Fedora / KDE Plasma: system and Python packages, config.ini,
# the daemon and config GUI services, and Keeper Fill setup.
# Run it as your normal user from a terminal; it asks for sudo once. Safe to run again.
set -euo pipefail
BIN="$(cd "$(dirname "$0")" && pwd)"
LINUX="$(dirname "$BIN")"

if (( EUID == 0 )); then
  echo "Run this as your normal user, not root; it asks for sudo when it needs it." >&2
  exit 1
fi

step() { printf '\n==> %s\n' "$*"; }

step "System packages, keyboard access and /dev/uinput (asks for your password)"
sudo "$BIN/install-fedora-deps.sh"

step "Python packages"
python3 -m pip install --user -r "$LINUX/requirements.txt"

step "Settings (config.ini)"
"$BIN/create-config.sh"

step "Install the app outside this checkout"
"$BIN/install-runtime.sh"
RUNTIME="${XDG_DATA_HOME:-$HOME/.local/share}/workshortcuts"

step "Daemon and config GUI services, then Keeper Fill setup"
"$RUNTIME/linux/bin/install-systemd-user.sh"

step "Done"
echo "Keeper Fill: Ctrl+Alt+Shift+K shows or hides search, Ctrl+Alt+Shift+H hides the fill panel; the gold shield is in the tray."
echo "Hotstring editor and settings: http://127.0.0.1:17865/"
echo "Logs: journalctl --user -u workshortcuts.service -f"
echo "Log out and back in once so keyboard access applies to your whole session."
