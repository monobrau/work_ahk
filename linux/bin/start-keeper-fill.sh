#!/usr/bin/env bash
# Start menu / application menu: start Keeper Fill, then open its search window.
# Safe when it is already running. Fedora and Omarchy both launch this from a desktop entry.
set -euo pipefail
if ! systemctl --user cat keeper-fill.service >/dev/null 2>&1; then
  echo "Keeper Fill has no service yet. From the repo, run linux/bin/install-systemd-user.sh" >&2
  exit 1
fi
systemctl --user start keeper-fill.service
runtime="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
mkdir -p "$runtime"
: > "$runtime/keeper-fill-show"
