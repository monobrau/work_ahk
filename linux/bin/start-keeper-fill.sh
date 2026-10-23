#!/usr/bin/env bash
# Start menu / application menu: start Keeper Fill, then open its search window.
# Safe when it is already running. Fedora and Omarchy both launch this from a desktop entry.
set -euo pipefail
systemctl --user start workshortcuts.service
runtime="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
mkdir -p "$runtime"
: > "$runtime/keeper-fill-show"
