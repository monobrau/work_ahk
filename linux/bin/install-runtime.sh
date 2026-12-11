#!/usr/bin/env bash
# Copy this checkout to the directory Fedora and Omarchy actually run, and remember its commit.
# Settings stay in ~/.config/workshortcuts. Safe to run again.
set -euo pipefail
SOURCE="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="${XDG_DATA_HOME:-$HOME/.local/share}/workshortcuts"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/workshortcuts"

if ! git -C "$SOURCE" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "Install from a git checkout so the update check knows which commit this is." >&2
  exit 1
fi

sha="$(git -C "$SOURCE" rev-parse HEAD)"
# Installed copies track main so a clone whose default is still an old agent branch
# does not keep updating from that branch after install.
if git -C "$SOURCE" rev-parse --verify --quiet origin/main >/dev/null; then
  branch=main
else
  branch="$(git -C "$SOURCE" rev-parse --abbrev-ref HEAD)"
  if [[ "$branch" == "HEAD" || -z "$branch" ]]; then
    branch=main
  fi
fi
origin="$(git -C "$SOURCE" remote get-url origin)"
mkdir -p "$CONFIG_DIR"

if [[ -f "$SOURCE/config.ini" && ! -f "$CONFIG_DIR/config.ini" ]]; then
  cp "$SOURCE/config.ini" "$CONFIG_DIR/config.ini"
  echo "Copied settings to $CONFIG_DIR/config.ini"
fi

if [[ -n "$(git -C "$SOURCE" status --porcelain --untracked-files=no)" ]]; then
  echo "This checkout has uncommitted changes. The installed copy is the last commit, so those edits stay here."
fi

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
mkdir -p "$STAGING/tree"
git -C "$SOURCE" archive --format=tar HEAD | tar -x -C "$STAGING/tree"

previous="$DEST.prev"
rm -rf "$previous"
if [[ -d "$DEST" ]]; then
  mv "$DEST" "$previous"
fi
if ! mv "$STAGING/tree" "$DEST"; then
  if [[ -d "$previous" ]]; then
    mv "$previous" "$DEST"
  fi
  echo "Could not install to $DEST" >&2
  exit 1
fi
rm -rf "$previous"

python3 - "$CONFIG_DIR/install.json" "$sha" "$branch" "$origin" <<'PY'
import json
import sys

path, sha, branch, origin = sys.argv[1:]
with open(path, "w", encoding="utf-8") as handle:
    json.dump({"sha": sha, "branch": branch, "origin": origin}, handle, indent=2)
    handle.write("\n")
PY
echo "Installed $DEST at ${sha:0:7} ($branch)"
