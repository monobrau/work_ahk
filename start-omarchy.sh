#!/usr/bin/env bash
# Start Work Shortcuts on Arch / Omarchy (the daemon and the settings page).
# Run it from the repo as your normal user. Safe to run when it is already running.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"

if (( EUID == 0 )); then
  echo "Run this as your normal user, not root." >&2
  exit 1
fi

if [[ -r /etc/os-release ]] && ! grep -q '^ID=omarchy$' /etc/os-release; then
  echo "This machine is not Omarchy. For Fedora, run ./start-fedora.sh." >&2
  exit 1
fi

if ! systemctl --user cat workshortcuts.service >/dev/null 2>&1; then
  echo "Work Shortcuts is not installed yet. From this folder, run ./linux/bin/install-omarchy.sh" >&2
  exit 1
fi

systemctl --user start workshortcuts.service workshortcuts-gui.service
if systemctl --user cat keeper-fill.service >/dev/null 2>&1; then
  systemctl --user start keeper-fill.service
fi
"$ROOT/linux/bin/pin-omarchy-tray.sh"

echo "Work Shortcuts is running."
echo "Settings: http://127.0.0.1:17865/"
echo "Logs: journalctl --user -u workshortcuts.service -f"
