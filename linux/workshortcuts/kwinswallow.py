"""Keep registered hotkeys out of the focused window on KDE.

The daemon reads the keyboard itself, but it does not grab the device: a grab
swallows the modifier key-ups and leaves Alt or Ctrl stuck. The chord therefore
also reaches the focused window. Chrome's system print dialog is Ctrl+Alt+P,
and an extra Shift does not stop it, so Ctrl+Alt+Shift+P opens print in the
browser and, through the ScreenConnect web client, in the guest.

Hyprland consumes the chord with a bind, and AutoHotkey consumes it on Windows.
KWin does it with a shortcut whose action is empty: KWin eats the chord, and
the daemon still sees the keys and types the password.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)

active = False
PLUGIN = "workshortcuts-swallow"

_MODS = {"ctrl": "Ctrl", "alt": "Alt", "shift": "Shift", "meta": "Meta"}
_KEYS = {
    "space": "Space",
    "tab": "Tab",
    "enter": "Return",
    "esc": "Escape",
    "grave": "`",
    "slash": "/",
    "comma": ",",
    "dot": ".",
    "minus": "-",
    "equal": "=",
}


def activate() -> None:
    """Turn swallowing on for this process when it is running under KDE, not Hyprland."""
    global active
    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "")
    active = not os.environ.get("HYPRLAND_INSTANCE_SIGNATURE") and (
        "KDE" in desktop or os.environ.get("KDE_FULL_SESSION") == "true"
    )


def kde_sequence(combo: str) -> str | None:
    """ctrl+alt+shift+p -> Ctrl+Alt+Shift+P. None when KWin has no such key."""
    parts = [part for part in combo.split("+") if part]
    if len(parts) < 2:
        return None
    mods = []
    for part in parts[:-1]:
        name = _MODS.get(part)
        if name is None:
            return None
        mods.append(name)
    key = _KEYS.get(parts[-1])
    if key is None and len(parts[-1]) == 1 and parts[-1].isalpha():
        key = parts[-1].upper()
    if key is None:
        return None
    return "+".join([*mods, key])


def sync(combos) -> None:
    """Register exactly these hotkeys so the focused window does not see them."""
    if not active:
        return
    wanted = sorted({seq for combo in combos if (seq := kde_sequence(combo))})
    path = _script_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_script(wanted), encoding="utf-8")
        try:
            _kwin("unloadScript", PLUGIN)
        except OSError:
            pass
        _kwin("loadScript", str(path), PLUGIN)
        _kwin("start")
    except OSError:
        log.warning("Could not ask KWin to swallow hotkeys", exc_info=True)
        return
    log.info("KWin will swallow %d hotkey%s", len(wanted), "" if len(wanted) == 1 else "s")


def clear() -> None:
    """Remove the shortcuts this process registered."""
    if not active:
        return
    try:
        _kwin("unloadScript", PLUGIN)
    except OSError:
        log.warning("Could not remove KWin hotkey shortcuts", exc_info=True)


def _script(sequences: list[str]) -> str:
    return (
        f"var shortcuts = {json.dumps(sequences)};\n"
        "for (var i = 0; i < shortcuts.length; i++) {\n"
        "    registerShortcut('ws-' + shortcuts[i], 'Work Shortcuts', shortcuts[i], function () {});\n"
        "}\n"
    )


def _script_path() -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    return Path(runtime) / "workshortcuts-swallow.js"


def _kwin(method: str, *args: str) -> None:
    binary = next((name for name in ("qdbus6", "qdbus-qt6", "qdbus") if shutil.which(name)), None)
    if binary is None:
        raise OSError("qdbus is not installed")
    done = subprocess.run(
        [binary, "org.kde.KWin", "/Scripting", f"org.kde.kwin.Scripting.{method}", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=5,
    )
    if done.returncode != 0:
        raise OSError(done.stderr.strip() or f"qdbus {method} failed")
