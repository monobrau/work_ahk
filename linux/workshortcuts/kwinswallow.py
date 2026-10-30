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
_live: set[str] = set()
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


def live(owner: str = "keeper") -> bool:
    """True when KWin is not the compositor, or this app's shortcuts were loaded."""
    if not active:
        return True
    return owner in _live


def sync(combos, owner: str = "workshortcuts") -> None:
    """Register this app's hotkeys, and keep the other app's shortcuts.

    Work Shortcuts and Keeper Fill each swallow their own chords. One script
    holds both, so a restart of either app does not drop the other's keys.
    """
    if not active:
        return
    wanted = sorted({seq for combo in combos if (seq := kde_sequence(combo))})
    state = _read_state()
    state[owner] = wanted
    if not _load(sorted(_union(state))):
        _live.discard(owner)
        return
    _live.add(owner)
    _write_state(state)
    log.info("KWin will swallow %d hotkey%s", len(_union(state)), "" if len(_union(state)) == 1 else "s")


def clear(owner: str = "workshortcuts") -> None:
    """Remove this app's shortcuts and leave the other app's in place."""
    if not active:
        return
    state = _read_state()
    state.pop(owner, None)
    current = sorted(_union(state))
    if not current:
        try:
            _kwin("unloadScript", PLUGIN)
        except OSError:
            log.warning("Could not remove KWin hotkey shortcuts", exc_info=True)
            return
        _live.discard(owner)
        _write_state({})
        return
    if _load(current):
        _live.discard(owner)
        _write_state(state)


def _load(sequences: list[str]) -> bool:
    path = _script_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_script(sequences), encoding="utf-8")
        try:
            _kwin("unloadScript", PLUGIN)
        except OSError:
            pass
        _kwin("loadScript", str(path), PLUGIN)
        _kwin("start")
    except OSError:
        log.warning("Could not ask KWin to swallow hotkeys", exc_info=True)
        return False
    return True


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


def _union(state: dict[str, list[str]]) -> set[str]:
    found: set[str] = set()
    for sequences in state.values():
        found.update(sequences)
    return found


def _read_state() -> dict[str, list[str]]:
    try:
        data = json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        str(name): [seq for seq in sequences if isinstance(seq, str)]
        for name, sequences in data.items()
        if isinstance(sequences, list)
    }


def _write_state(state: dict[str, list[str]]) -> None:
    path = _state_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state) + "\n", encoding="utf-8")
    except OSError:
        log.warning("Could not remember KWin hotkey shortcuts in %s", path)


def _state_path() -> Path:
    return _script_path().with_name("workshortcuts-swallow-owners.json")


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
