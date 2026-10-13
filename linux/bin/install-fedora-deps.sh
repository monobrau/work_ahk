#!/usr/bin/env bash
# System setup for Fedora: installs the packages the daemon needs, lets your user
# read keyboards and write /dev/uinput, and loads the uinput module at boot.
# Run once with sudo. Safe to run again. Log out and back in afterwards
# so the new group applies to your whole session.
set -euo pipefail

if (( EUID != 0 )); then
  exec sudo "$0" "$@"
fi

target="${SUDO_USER:-}"
[[ -n "$target" && "$target" != root ]] || { echo "Run this as your normal user (with sudo)." >&2; exit 1; }

packages=(
  python3-evdev python3-fastapi python3-uvicorn python3-keyring python3-pydantic
  python3-requests python3-xlib python3-pip python3-pyside6 python3-tkinter wl-clipboard libnotify
)
# dnf5 (Fedora 41+) skips packages a release lacks with --skip-unavailable; dnf4 with strict=0.
# Anything skipped is installed with pip afterwards.
dnf install -y --skip-unavailable "${packages[@]}" || dnf install -y --setopt=strict=0 "${packages[@]}"

usermod -aG input "$target"

cat > /etc/udev/rules.d/99-workshortcuts-uinput.rules <<'RULE'
KERNEL=="uinput", GROUP="input", MODE="0660", OPTIONS+="static_node=uinput"
RULE
echo uinput > /etc/modules-load.d/workshortcuts-uinput.conf
modprobe uinput
udevadm control --reload
udevadm trigger --name-match=uinput

echo "Done. Added $target to the input group; log out and back in to use it everywhere."
