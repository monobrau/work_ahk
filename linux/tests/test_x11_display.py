import os
from unittest.mock import patch

from workshortcuts.handlers import _allow_hotstring, _inject_lock
from workshortcuts.x11inject import _display_number, find_x11_display


def test_display_number():
    assert _display_number(":1") == 1
    assert _display_number(":10") == 10
    assert _display_number(":10.0") == 10
    assert _display_number(None) is None


def test_find_x11_display_ignores_local_xwayland():
    with (
        patch("workshortcuts.x11inject._owned_x_displays", return_value=[(1, ":1")]),
        patch.dict(os.environ, {"DISPLAY": ":1"}, clear=False),
    ):
        assert find_x11_display() is None


def test_find_x11_display_prefers_xrdp():
    with (
        patch(
            "workshortcuts.x11inject._owned_x_displays",
            return_value=[(1, ":1"), (10, ":10")],
        ),
        patch.dict(os.environ, {"DISPLAY": ":1"}, clear=False),
    ):
        assert find_x11_display() == ":10"


def test_find_x11_display_env_remote_only():
    with (
        patch("workshortcuts.x11inject._owned_x_displays", return_value=[]),
        patch.dict(os.environ, {"DISPLAY": ":10"}, clear=False),
    ):
        assert find_x11_display() == ":10"
    with (
        patch("workshortcuts.x11inject._owned_x_displays", return_value=[]),
        patch.dict(os.environ, {"DISPLAY": ":1"}, clear=False),
    ):
        assert find_x11_display() is None


def test_hotstring_debounce_blocks_second_backend():
    with _inject_lock:
        import workshortcuts.handlers as handlers

        handlers._last_hotstring = None
    assert _allow_hotstring("email_ckr", ":ckr") is True
    assert _allow_hotstring("email_ckr", ":ckr") is False
    assert _allow_hotstring("email_soc", ":soc") is True
