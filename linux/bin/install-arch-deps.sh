#!/usr/bin/env bash
# System setup for Arch / Omarchy: installs the packages the daemon needs, lets your user
# read keyboards and write /dev/uinput, and loads the uinput module at boot.
# Run once with sudo (or through pkexec). Safe to run again. Log out and back in afterwards
# so the new group applies to your whole session.
set -euo pipefail

if (( EUID != 0 )); then
  exec sudo "$0" "$@"
fi

target="${SUDO_USER:-}"
if [[ -z "$target" && -n "${PKEXEC_UID:-}" ]]; then
  target="$(id -nu "$PKEXEC_UID")"
fi
[[ -n "$target" && "$target" != root ]] || { echo "Run this as your normal user (with sudo)." >&2; exit 1; }

pacman -S --needed --noconfirm \
  python-evdev python-fastapi uvicorn python-keyring python-pydantic \
  python-requests python-xlib python-pip pyside6 tk wl-clipboard libnotify

usermod -aG input "$target"

cat > /etc/udev/rules.d/99-workshortcuts-uinput.rules <<'RULE'
KERNEL=="uinput", GROUP="input", MODE="0660", OPTIONS+="static_node=uinput"
RULE
echo uinput > /etc/modules-load.d/workshortcuts-uinput.conf
modprobe uinput
udevadm control --reload
udevadm trigger --name-match=uinput

echo "Done. Added $target to the input group; log out and back in to use it everywhere."
