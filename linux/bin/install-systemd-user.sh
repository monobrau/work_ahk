#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
mkdir -p "$UNIT_DIR" "$APPS_DIR"

install_unit() {
  local name="$1" desc="$2" exec="$3"
  local unit="$UNIT_DIR/$name"
  cat >"$unit" <<EOF
[Unit]
Description=$desc
After=graphical-session.target
PartOf=graphical-session.target
StartLimitIntervalSec=30
StartLimitBurst=5

[Service]
Type=simple
WorkingDirectory=$ROOT
Environment=PYTHONPATH=$ROOT
ExecStart=$exec
Restart=on-failure
RestartSec=3

[Install]
WantedBy=graphical-session.target
EOF
  echo "Installed unit: $unit"
}

install_unit workshortcuts.service \
  "Work Shortcuts keyboard automation daemon" \
  "$ROOT/bin/run-daemon.sh"
install_unit workshortcuts-gui.service \
  "Work Shortcuts config GUI" \
  "$ROOT/bin/run-gui.sh --no-browser"
install_unit keeper-fill.service \
  "Keeper Fill" \
  "$ROOT/bin/run-keeper.sh"

systemctl --user daemon-reload
systemctl --user enable workshortcuts.service workshortcuts-gui.service keeper-fill.service
systemctl --user restart workshortcuts.service workshortcuts-gui.service keeper-fill.service

DESKTOP_FILE="$ROOT/workshortcuts-gui.desktop"
if [[ -f "$DESKTOP_FILE" ]]; then
  install -m 0755 "$DESKTOP_FILE" "$APPS_DIR/workshortcuts-gui.desktop"
  if [[ -d "$DESKTOP_DIR" ]]; then
    install -m 0755 "$DESKTOP_FILE" "$DESKTOP_DIR/Work Shortcuts.desktop"
    if command -v gio >/dev/null; then
      gio set "$DESKTOP_DIR/Work Shortcuts.desktop" metadata::trusted true 2>/dev/null || true
    fi
  fi
fi

ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
mkdir -p "$ICON_DIR"
install -m 0644 "$ROOT/data/icons/keeper-fill.svg" "$ICON_DIR/keeper-fill.svg"
sed "s|@BIN@|$ROOT/bin|" "$ROOT/keeper-fill.desktop.in" > "$APPS_DIR/keeper-fill.desktop"
chmod 0644 "$APPS_DIR/keeper-fill.desktop"
if command -v update-desktop-database >/dev/null; then
  update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi
echo "Keeper Fill is in the application menu."

echo "Started: workshortcuts.service workshortcuts-gui.service keeper-fill.service"
echo "GUI: http://127.0.0.1:17865/"
echo "Logs: journalctl --user -u workshortcuts-gui.service -f"

if [[ -t 0 ]]; then
  echo
  echo "Keeper Fill setup:"
  "$ROOT/bin/setup-keeper.sh" || echo "Keeper Fill setup did not finish. Run bin/setup-keeper.sh again later."
fi
