#!/usr/bin/env bash
# One-step install for Arch / Omarchy: system packages, config.ini, the daemon and config GUI
# services, Keeper Fill setup, and the Hyprland window rules for the Keeper panel.
# Run it as your normal user from a terminal; it asks for sudo once. Safe to run again.
set -euo pipefail
BIN="$(cd "$(dirname "$0")" && pwd)"
LINUX="$(dirname "$BIN")"
REPO="$(dirname "$LINUX")"
CONFIG="$REPO/config.ini"

if (( EUID == 0 )); then
  echo "Run this as your normal user, not root; it asks for sudo when it needs it." >&2
  exit 1
fi

step() { printf '\n==> %s\n' "$*"; }

step "System packages, keyboard access and /dev/uinput (asks for your password)"
sudo "$BIN/install-arch-deps.sh"

step "Settings (config.ini)"
if [[ -f "$CONFIG" ]]; then
  echo "Keeping the existing $CONFIG"
else
  cp "$REPO/config.ini.example" "$CONFIG"
  if [[ -t 0 ]]; then
    read -rp "Your full name: " full_name
    read -rp "Your work email: " work_email
    read -rp "Keeper sign-in email [$work_email]: " keeper_email
    FULL_NAME="$full_name" WORK_EMAIL="$work_email" KEEPER_EMAIL="${keeper_email:-$work_email}" \
      python3 - "$CONFIG" <<'PY'
import os
import sys

path = sys.argv[1]
full = os.environ["FULL_NAME"].strip()
values = {
    ("User", "full_name"): full,
    ("User", "first_name"): full.split()[0] if full else "",
    ("Emails", "personal_riverrun"): os.environ["WORK_EMAIL"].strip(),
    ("Keeper", "email"): os.environ["KEEPER_EMAIL"].strip(),
}
lines, section = [], ""
with open(path, encoding="utf-8") as fh:
    for line in fh:
        text = line.strip()
        if text.startswith("[") and text.endswith("]"):
            section = text[1:-1]
        elif "=" in text and not text.startswith(";"):
            key = text.split("=", 1)[0].strip()
            if values.get((section, key)):
                line = f"{key}={values[(section, key)]}\n"
        lines.append(line)
with open(path, "w", encoding="utf-8") as fh:
    fh.writelines(lines)
PY
    echo "Saved $CONFIG. Change the other emails and URLs later in the Config tab of http://127.0.0.1:17865/"
  else
    echo "Created $CONFIG from the example. Put your name and emails in it, then run this script again."
  fi
fi

step "Daemon and config GUI services, then Keeper Fill setup"
"$BIN/install-systemd-user.sh"

step "Hyprland window rules for the Keeper panel"
HYPR="${XDG_CONFIG_HOME:-$HOME/.config}/hypr/hyprland.lua"
if [[ ! -f "$HYPR" ]]; then
  echo "No $HYPR here. Add the Keeper window rules from linux/README.md (Arch / Omarchy) to your Hyprland config."
elif grep -q "Keeper Fill" "$HYPR"; then
  echo "Already in $HYPR"
else
  before="$(hyprctl configerrors 2>/dev/null || true)"
  cp "$HYPR" "$HYPR.before-workshortcuts"
  cat >>"$HYPR" <<'LUA'

-- Work Shortcuts: the Keeper Fill panel floats on every workspace without taking focus.
o.window(
  { title = "^Keeper Fill$" },
  { float = true, pin = true, no_initial_focus = true, move = { "monitor_w-window_w-24", "monitor_h-window_h-24" } }
)
o.window({ title = "^Keeper Fill — search$" }, { float = true, center = true })
o.window({ title = "^Keeper Fill Setup$" }, { float = true, center = true, size = { 760, 720 } })
LUA
  hyprctl reload >/dev/null 2>&1 || true
  after="$(hyprctl configerrors 2>/dev/null || true)"
  if [[ "$after" != "$before" ]]; then
    cp "$HYPR.before-workshortcuts" "$HYPR"
    hyprctl reload >/dev/null 2>&1 || true
    echo "Hyprland did not accept the rules, so $HYPR is back as it was:"
    echo "$after"
    echo "Add the rules from linux/README.md (Arch / Omarchy) by hand."
  else
    echo "Added to $HYPR (backup: $HYPR.before-workshortcuts)"
  fi
fi

step "Done"
echo "Keeper Fill: Ctrl+Alt+Shift+K searches the vault; the gold shield is in the tray."
echo "Hotstring editor and settings: http://127.0.0.1:17865/"
echo "Logs: journalctl --user -u workshortcuts.service -f"
echo "Log out and back in once so keyboard access applies to your whole session."
