#!/usr/bin/env bash
# Omarchy's bar keeps every unpinned StatusNotifier icon in a collapsed drawer,
# so the Keeper Fill shield is registered and still invisible. Pin that id.
# The shell watches ~/.config/omarchy/shell.json and applies the change itself.
set -euo pipefail

cfg="${XDG_CONFIG_HOME:-$HOME/.config}/omarchy/shell.json"
if [[ ! -f "$cfg" ]]; then
  echo "No $cfg, so there is no Omarchy bar to pin the icon on."
  exit 0
fi

python3 - "$cfg" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    data = json.load(handle)

layout = data.get("bar", {}).get("layout", {})
found = False
changed = False
for section in ("left", "center", "right"):
    entries = layout.get(section)
    if not isinstance(entries, list):
        continue
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("id") != "omarchy.tray":
            continue
        found = True
        pinned = entry.get("pinned")
        if not isinstance(pinned, list):
            pinned = []
        if "Keeper Fill" not in pinned:
            entry["pinned"] = [*pinned, "Keeper Fill"]
            changed = True

if not found:
    print("Omarchy's bar has no tray widget, so the shield stays on the default tray.")
elif changed:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    print("Pinned the Keeper Fill shield on the Omarchy bar.")
else:
    print("The Keeper Fill shield is already pinned on the Omarchy bar.")
PY
