#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"

# If an xrdp session imported DISPLAY=:10 into systemd --user, dbus-activated
# apps (Brave/Edge via xdg-open) keep opening on RDP. Prefer local Xwayland.
if [[ -n "${WAYLAND_DISPLAY:-}" && -S /tmp/.X11-unix/X1 ]]; then
  systemctl --user set-environment DISPLAY=:1 WAYLAND_DISPLAY="$WAYLAND_DISPLAY" XDG_SESSION_TYPE=wayland 2>/dev/null || true
  xauth="$(ls "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"/xauth_* 2>/dev/null | head -1 || true)"
  if [[ -n "$xauth" ]]; then
    systemctl --user set-environment "XAUTHORITY=$xauth" 2>/dev/null || true
  fi
fi

# systemd --user keeps the group set from when the session manager started.
# If that predates joining 'input', re-exec with sg so /dev/input is readable.
if ! id -nG | grep -qw input; then
  cmd="export PYTHONPATH=$(printf %q "$PYTHONPATH"); exec python3 -m workshortcuts.main"
  if [[ $# -gt 0 ]]; then
    cmd+=" $(printf '%q ' "$@")"
  fi
  if command -v sg >/dev/null; then
    exec sg input -c "$cmd"
  fi
  exec newgrp input <<<"$cmd"  # util-linux (Arch) has newgrp but no sg
fi
exec python3 -m workshortcuts.main "$@"
