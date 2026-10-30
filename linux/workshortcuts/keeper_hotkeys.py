"""Keeper Fill's hotkeys.

Work Shortcuts does not register these. On Linux, ``keeper_app`` listens for
them. On Windows, ``keeper.ahk`` does, and each one tells the daemon to type.
The chords match the list in ``keeper.ahk``.
"""

from __future__ import annotations

from typing import Any

KEEPER_HOTKEYS: list[dict[str, Any]] = [
    {"id": "keeper_search", "combo": "ctrl+alt+shift+k", "enabled": True, "action": "keeper_search"},
    {"id": "keeper_fill", "combo": "ctrl+alt+shift+m", "enabled": True, "action": "keeper_fill_macro"},
    {"id": "keeper_username", "combo": "ctrl+alt+shift+l", "enabled": True, "action": "keeper_fill_username"},
    {"id": "keeper_copy_password", "combo": "ctrl+alt+shift+c", "enabled": True, "action": "keeper_copy_password"},
    {"id": "keeper_password", "combo": "ctrl+alt+shift+p", "enabled": True, "action": "keeper_fill_password"},
    {"id": "keeper_totp", "combo": "ctrl+alt+shift+t", "enabled": True, "action": "keeper_fill_totp"},
    {"id": "keeper_url", "combo": "ctrl+alt+shift+w", "enabled": True, "action": "keeper_fill_url"},
    {"id": "keeper_paste", "combo": "ctrl+alt+shift+space", "enabled": True, "action": "keeper_fill_paste"},
    {"id": "keeper_toggle", "combo": "ctrl+alt+shift+h", "enabled": True, "action": "keeper_toggle_panel"},
    {"id": "keeper_ctrl_alt_del", "combo": "ctrl+alt+shift+d", "enabled": True, "action": "keeper_ctrl_alt_del"},
]


def is_keeper_action(action: object) -> bool:
    """True for a hotkey that types from the vault or drives the Keeper window."""
    return str(action or "").startswith("keeper_")
