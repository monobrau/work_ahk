"""Keep registered hotkeys out of the focused window on Hyprland.

The daemon reads the keyboard itself, but it does not grab the device: a grab
swallows the modifier key-ups and leaves Alt or Ctrl stuck. The chord therefore
also reaches the focused window. Chrome's system print dialog is Ctrl+Alt+P,
and an extra Shift does not stop it, so Ctrl+Alt+Shift+P opens print in the
browser and, through the ScreenConnect web client, in the guest. The Windows
client never shows that because AutoHotkey consumes the chord first.

A Hyprland bind with dont_inhibit consumes the chord even when ScreenConnect
asks to inhibit shortcuts. The daemon still sees the keys and types the
password. The guest never receives the chord.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from .hyprwatch import _command

log = logging.getLogger(__name__)

active = False
_live: set[str] = set()

_MODS = {"ctrl": "CTRL", "alt": "ALT", "shift": "SHIFT", "meta": "SUPER"}
_KEYS = {
    "space": "SPACE",
    "tab": "TAB",
    "enter": "RETURN",
    "esc": "ESCAPE",
    "grave": "GRAVE",
    "slash": "SLASH",
    "comma": "comma",
    "dot": "PERIOD",
    "minus": "MINUS",
    "equal": "EQUAL",
}


def activate() -> None:
    """Turn swallowing on for this process when it is running under Hyprland."""
    global active
    active = bool(os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"))


def hypr_chord(combo: str) -> str | None:
    """ctrl+alt+shift+p -> CTRL + ALT + SHIFT + P. None when Hyprland has no such key."""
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
    return " + ".join([*mods, key])


def live(owner: str = "keeper") -> bool:
    """True when Hyprland is not the compositor, or this app's binds were accepted."""
    if not active:
        return True
    return owner in _live


def sync(combos, owner: str = "workshortcuts") -> None:
    """Bind this app's hotkeys, and keep the other app's binds.

    Work Shortcuts and Keeper Fill each swallow their own chords. The state file
    remembers both, so one process restarting does not drop the other's keys.
    """
    if not active:
        return
    wanted = sorted({chord for combo in combos if (chord := hypr_chord(combo))})
    state = _read_state()
    previous = _union(state)
    state[owner] = wanted
    current = _union(state)
    script = _script(sorted(previous | current), sorted(current))
    try:
        reply = _command(f"eval {script}", timeout=2.0)
    except OSError:
        _live.discard(owner)
        log.warning("Could not ask Hyprland to swallow hotkeys", exc_info=True)
        return
    if reply.strip() not in {"ok", ""}:
        _live.discard(owner)
        log.warning("Hyprland did not swallow hotkeys: %s", reply.strip()[:200])
        return
    _live.add(owner)
    _write_state(state)
    log.info("Hyprland will swallow %d hotkey%s", len(current), "" if len(current) == 1 else "s")


def clear(owner: str = "workshortcuts") -> None:
    """Remove this app's binds and leave the other app's in place."""
    if not active:
        return
    state = _read_state()
    previous = _union(state)
    state.pop(owner, None)
    current = _union(state)
    if not previous and not current:
        return
    try:
        _command(f"eval {_script(sorted(previous), sorted(current))}", timeout=2.0)
    except OSError:
        log.warning("Could not remove Hyprland hotkey binds", exc_info=True)
        return
    _live.discard(owner)
    _write_state(state)


def _script(unbind: list[str], bind: list[str]) -> str:
    lines = [
        "pcall(function()",
        *[f"  hl.unbind({_lua_string(chord)})" for chord in unbind],
        "end)",
        *[
            "hl.bind("
            f"{_lua_string(chord)}, function() end, "
            "{ dont_inhibit = true, description = \"Work Shortcuts\" })"
            for chord in bind
        ],
    ]
    return " ".join(lines)


def _lua_string(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _state_path() -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    return Path(runtime) / "workshortcuts-hypr-binds"


def _union(state: dict[str, list[str]]) -> set[str]:
    found: set[str] = set()
    for chords in state.values():
        found.update(chords)
    return found


def _read_state() -> dict[str, list[str]]:
    try:
        text = _state_path().read_text(encoding="utf-8")
    except OSError:
        return {}
    text = text.strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return {}
        if not isinstance(data, dict):
            return {}
        return {
            str(owner): [chord for chord in chords if isinstance(chord, str)]
            for owner, chords in data.items()
            if isinstance(chords, list)
        }
    # Older builds stored one chord per line, all of them Work Shortcuts'.
    return {"workshortcuts": [line for line in text.splitlines() if line]}


def _write_state(state: dict[str, list[str]]) -> None:
    path = _state_path()
    try:
        path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    except OSError:
        log.warning("Could not remember Hyprland hotkey binds in %s", path)
