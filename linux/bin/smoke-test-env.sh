#!/usr/bin/env bash
# Check whether this user can read keyboards and write uinput.
set -euo pipefail

echo "== Groups =="
id

echo "== input group =="
if id -nG | tr ' ' '\n' | grep -qx input; then
  echo "OK: user is in 'input' group"
else
  echo "MISSING: add yourself with: sudo usermod -aG input \"$USER\" && then re-login"
fi

echo "== /dev/uinput =="
if [[ -w /dev/uinput ]]; then
  echo "OK: /dev/uinput is writable"
else
  echo "WARN: /dev/uinput not writable (Steam uaccess tag usually fixes this)"
fi

echo "== python evdev keyboards =="
python3 - <<'PY'
from evdev import list_devices, InputDevice, ecodes
opened = 0
for path in list_devices():
    try:
        d = InputDevice(path)
    except PermissionError:
        continue
    caps = d.capabilities().get(ecodes.EV_KEY, [])
    if ecodes.KEY_A in caps and ecodes.KEY_Z in caps:
        print(f"OK readable keyboard: {d.name} ({path})")
        opened += 1
    d.close()
if not opened:
    print("FAIL: no readable keyboards")
    raise SystemExit(1)
PY

echo "== uinput create =="
python3 - <<'PY'
from evdev import UInput, ecodes
ui = UInput({ecodes.EV_KEY: [ecodes.KEY_A]}, name="WorkShortcuts-smoke")
ui.close()
print("OK: uinput device created")
PY

echo "All smoke checks passed."
