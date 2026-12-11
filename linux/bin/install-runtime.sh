#!/usr/bin/env bash
# Copy this checkout (or a GitHub tarball when there is no local git) to the directory
# Fedora and Omarchy actually run, and remember its commit.
# Settings stay in ~/.config/workshortcuts. Safe to run again.
set -euo pipefail

REPO_OWNER=monobrau
REPO_NAME=work_ahk
REPO_ORIGIN="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
PREFERRED_BRANCH=main
DEST="${XDG_DATA_HOME:-$HOME/.local/share}/workshortcuts"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/workshortcuts"
UA="WorkShortcuts-Installer"

_script_dir() {
  local self="${BASH_SOURCE[0]:-$0}"
  if [[ -n "$self" && "$self" != "bash" && "$self" != "-" && -f "$self" ]]; then
    cd "$(dirname "$self")" && pwd
    return 0
  fi
  return 1
}

_github_main_sha() {
  curl -fsSL \
    -H "User-Agent: $UA" \
    -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/commits/${PREFERRED_BRANCH}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["sha"])'
}

_write_install_json() {
  local path="$1" sha="$2" branch="$3" origin="$4"
  python3 - "$path" "$sha" "$branch" "$origin" <<'PY'
import json
import sys

path, sha, branch, origin = sys.argv[1:]
with open(path, "w", encoding="utf-8") as handle:
    json.dump({"sha": sha, "branch": branch, "origin": origin}, handle, indent=2)
    handle.write("\n")
PY
}

_swap_dest() {
  local staging_tree="$1"
  local previous="$DEST.prev"
  rm -rf "$previous"
  if [[ -d "$DEST" ]]; then
    mv "$DEST" "$previous"
  fi
  if ! mv "$staging_tree" "$DEST"; then
    if [[ -d "$previous" ]]; then
      mv "$previous" "$DEST"
    fi
    echo "Could not install to $DEST" >&2
    exit 1
  fi
  rm -rf "$previous"
}

_install_from_github() {
  local sha branch staging archive
  sha="$(_github_main_sha)"
  branch="$PREFERRED_BRANCH"
  mkdir -p "$CONFIG_DIR" "$DEST"
  staging="$(mktemp -d)"
  trap 'rm -rf "$staging"' RETURN
  mkdir -p "$staging/tree"
  archive="$staging/repo.tar.gz"
  echo "Downloading ${PREFERRED_BRANCH} (${sha:0:7}) from GitHub..."
  curl -fsSL \
    -H "User-Agent: $UA" \
    -o "$archive" \
    "https://github.com/${REPO_OWNER}/${REPO_NAME}/archive/${sha}.tar.gz"
  tar -xzf "$archive" -C "$staging/tree" --strip-components=1
  if [[ ! -d "$staging/tree/linux/workshortcuts" ]]; then
    echo "The downloaded copy is not Work Shortcuts." >&2
    exit 1
  fi
  _swap_dest "$staging/tree"
  trap - RETURN
  rm -rf "$staging"
  _write_install_json "$CONFIG_DIR/install.json" "$sha" "$branch" "$REPO_ORIGIN"
  echo "Installed $DEST at ${sha:0:7} ($branch)"
}

_install_from_checkout() {
  local source="$1"
  local sha branch origin staging
  sha="$(git -C "$source" rev-parse HEAD)"
  if git -C "$source" rev-parse --verify --quiet origin/main >/dev/null; then
    branch=main
  else
    branch="$(git -C "$source" rev-parse --abbrev-ref HEAD)"
    if [[ "$branch" == "HEAD" || -z "$branch" ]]; then
      branch=main
    fi
  fi
  origin="$(git -C "$source" remote get-url origin)"
  mkdir -p "$CONFIG_DIR"

  if [[ -f "$source/config.ini" && ! -f "$CONFIG_DIR/config.ini" ]]; then
    cp "$source/config.ini" "$CONFIG_DIR/config.ini"
    echo "Copied settings to $CONFIG_DIR/config.ini"
  fi

  if [[ -n "$(git -C "$source" status --porcelain --untracked-files=no)" ]]; then
    echo "This checkout has uncommitted changes. The installed copy is the last commit, so those edits stay here."
  fi

  staging="$(mktemp -d)"
  trap 'rm -rf "$staging"' RETURN
  mkdir -p "$staging/tree"
  git -C "$source" archive --format=tar HEAD | tar -x -C "$staging/tree"
  _swap_dest "$staging/tree"
  trap - RETURN
  rm -rf "$staging"
  _write_install_json "$CONFIG_DIR/install.json" "$sha" "$branch" "$origin"
  echo "Installed $DEST at ${sha:0:7} ($branch)"
}

SOURCE=""
if BIN_DIR="$(_script_dir)"; then
  SOURCE="$(cd "$BIN_DIR/../.." && pwd)"
fi

if [[ -n "$SOURCE" ]] && command -v git >/dev/null 2>&1 \
  && git -C "$SOURCE" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  _install_from_checkout "$SOURCE"
else
  _install_from_github
fi
