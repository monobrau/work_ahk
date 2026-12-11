#!/usr/bin/env bash
# One-step install for Arch / Omarchy: system packages, config.ini, the daemon and config GUI
# services, Keeper Fill setup, and the Hyprland window rules for the Keeper panel.
# Run it as your normal user from a terminal; it asks for sudo once. Safe to run again.
#
# From a checkout:
#   ./linux/bin/install-omarchy.sh
# Without cloning or installing git:
#   curl -fsSL https://raw.githubusercontent.com/monobrau/work_ahk/main/linux/bin/install-omarchy.sh | bash
set -euo pipefail

REPO_OWNER=monobrau
REPO_NAME=work_ahk
REPO_ORIGIN="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
PREFERRED_BRANCH=main
UA="WorkShortcuts-Installer"
DEST="${XDG_DATA_HOME:-$HOME/.local/share}/workshortcuts"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/workshortcuts"

if (( EUID == 0 )); then
  echo "Run this as your normal user, not root; it asks for sudo when it needs it." >&2
  exit 1
fi

step() { printf '\n==> %s\n' "$*"; }

_script_dir() {
  local self="${BASH_SOURCE[0]:-$0}"
  if [[ -n "$self" && "$self" != "bash" && "$self" != "-" && -f "$self" ]]; then
    cd "$(dirname "$self")" && pwd
    return 0
  fi
  return 1
}

_bootstrap_from_github() {
  local sha staging archive
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to download Work Shortcuts." >&2
    exit 1
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required to install Work Shortcuts." >&2
    exit 1
  fi
  sha="$(curl -fsSL \
    -H "User-Agent: $UA" \
    -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/commits/${PREFERRED_BRANCH}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["sha"])')"
  mkdir -p "$CONFIG_DIR"
  staging="$(mktemp -d)"
  trap 'rm -rf "$staging"' EXIT
  mkdir -p "$staging/tree"
  archive="$staging/repo.tar.gz"
  echo "Downloading ${PREFERRED_BRANCH} (${sha:0:7}) from GitHub..."
  curl -fsSL -H "User-Agent: $UA" -o "$archive" \
    "https://github.com/${REPO_OWNER}/${REPO_NAME}/archive/${sha}.tar.gz"
  tar -xzf "$archive" -C "$staging/tree" --strip-components=1
  if [[ ! -f "$staging/tree/linux/bin/install-omarchy.sh" ]]; then
    echo "The downloaded copy is not Work Shortcuts." >&2
    exit 1
  fi
  previous="$DEST.prev"
  rm -rf "$previous"
  if [[ -d "$DEST" ]]; then
    mv "$DEST" "$previous"
  fi
  if ! mv "$staging/tree" "$DEST"; then
    if [[ -d "$previous" ]]; then
      mv "$previous" "$DEST"
    fi
    echo "Could not install to $DEST" >&2
    exit 1
  fi
  rm -rf "$previous"
  python3 - "$CONFIG_DIR/install.json" "$sha" "$PREFERRED_BRANCH" "$REPO_ORIGIN" <<'PY'
import json
import sys

path, sha, branch, origin = sys.argv[1:]
with open(path, "w", encoding="utf-8") as handle:
    json.dump({"sha": sha, "branch": branch, "origin": origin}, handle, indent=2)
    handle.write("\n")
PY
  trap - EXIT
  rm -rf "$staging"
  echo "Installed $DEST at ${sha:0:7} ($PREFERRED_BRANCH)"
}

BIN=""
if BIN="$(_script_dir)" && [[ -f "$BIN/install-runtime.sh" ]]; then
  :
else
  step "Download Work Shortcuts (no local clone)"
  _bootstrap_from_github
  export WORKSHORTCUTS_BOOTSTRAPPED=1
  exec "$DEST/linux/bin/install-omarchy.sh" "$@"
fi

step "System packages, keyboard access and /dev/uinput (asks for your password)"
sudo "$BIN/install-arch-deps.sh"

step "Settings (config.ini)"
"$BIN/create-config.sh"

RUNTIME="${XDG_DATA_HOME:-$HOME/.local/share}/workshortcuts"
if [[ "${WORKSHORTCUTS_BOOTSTRAPPED:-}" == 1 ]]; then
  step "App already installed at $RUNTIME"
else
  step "Install the app outside this checkout"
  "$BIN/install-runtime.sh"
fi

step "Daemon and config GUI services, then Keeper Fill setup"
"$RUNTIME/linux/bin/install-systemd-user.sh"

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
o.window(
  { class = "^WorkShortcutsDialog$" },
  { float = true, pin = true, center = true, focus_on_activate = true, max_size = { 720, 640 } }
)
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

step "Tray icon on the bar"
"$BIN/pin-omarchy-tray.sh"

step "Done"
echo "Keeper Fill: Ctrl+Alt+Shift+K shows or hides search, Ctrl+Alt+Shift+H hides the fill panel; the gold shield is pinned on the bar."
echo "Hotstring editor and settings: http://127.0.0.1:17865/"
echo "Logs: journalctl --user -u workshortcuts.service -f"
echo "Log out and back in once so keyboard access applies to your whole session."
