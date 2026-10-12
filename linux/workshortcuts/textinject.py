"""Inject keystrokes via /dev/uinput (virtual keyboard)."""

from __future__ import annotations

import logging
import time
from typing import Iterable

from evdev import UInput, ecodes

log = logging.getLogger(__name__)

_MOD_KEY_CODES = (
    ecodes.KEY_LEFTCTRL,
    ecodes.KEY_RIGHTCTRL,
    ecodes.KEY_LEFTALT,
    ecodes.KEY_RIGHTALT,
    ecodes.KEY_LEFTSHIFT,
    ecodes.KEY_RIGHTSHIFT,
    ecodes.KEY_LEFTMETA,
    ecodes.KEY_RIGHTMETA,
)

# US QWERTY mapping for printable characters we care about.
# Shifted characters use KEY_* + KEY_LEFTSHIFT.
_SHIFT = ecodes.KEY_LEFTSHIFT

_CHAR_MAP: dict[str, tuple[int, bool]] = {
    "a": (ecodes.KEY_A, False),
    "b": (ecodes.KEY_B, False),
    "c": (ecodes.KEY_C, False),
    "d": (ecodes.KEY_D, False),
    "e": (ecodes.KEY_E, False),
    "f": (ecodes.KEY_F, False),
    "g": (ecodes.KEY_G, False),
    "h": (ecodes.KEY_H, False),
    "i": (ecodes.KEY_I, False),
    "j": (ecodes.KEY_J, False),
    "k": (ecodes.KEY_K, False),
    "l": (ecodes.KEY_L, False),
    "m": (ecodes.KEY_M, False),
    "n": (ecodes.KEY_N, False),
    "o": (ecodes.KEY_O, False),
    "p": (ecodes.KEY_P, False),
    "q": (ecodes.KEY_Q, False),
    "r": (ecodes.KEY_R, False),
    "s": (ecodes.KEY_S, False),
    "t": (ecodes.KEY_T, False),
    "u": (ecodes.KEY_U, False),
    "v": (ecodes.KEY_V, False),
    "w": (ecodes.KEY_W, False),
    "x": (ecodes.KEY_X, False),
    "y": (ecodes.KEY_Y, False),
    "z": (ecodes.KEY_Z, False),
    "A": (ecodes.KEY_A, True),
    "B": (ecodes.KEY_B, True),
    "C": (ecodes.KEY_C, True),
    "D": (ecodes.KEY_D, True),
    "E": (ecodes.KEY_E, True),
    "F": (ecodes.KEY_F, True),
    "G": (ecodes.KEY_G, True),
    "H": (ecodes.KEY_H, True),
    "I": (ecodes.KEY_I, True),
    "J": (ecodes.KEY_J, True),
    "K": (ecodes.KEY_K, True),
    "L": (ecodes.KEY_L, True),
    "M": (ecodes.KEY_M, True),
    "N": (ecodes.KEY_N, True),
    "O": (ecodes.KEY_O, True),
    "P": (ecodes.KEY_P, True),
    "Q": (ecodes.KEY_Q, True),
    "R": (ecodes.KEY_R, True),
    "S": (ecodes.KEY_S, True),
    "T": (ecodes.KEY_T, True),
    "U": (ecodes.KEY_U, True),
    "V": (ecodes.KEY_V, True),
    "W": (ecodes.KEY_W, True),
    "X": (ecodes.KEY_X, True),
    "Y": (ecodes.KEY_Y, True),
    "Z": (ecodes.KEY_Z, True),
    "0": (ecodes.KEY_0, False),
    "1": (ecodes.KEY_1, False),
    "2": (ecodes.KEY_2, False),
    "3": (ecodes.KEY_3, False),
    "4": (ecodes.KEY_4, False),
    "5": (ecodes.KEY_5, False),
    "6": (ecodes.KEY_6, False),
    "7": (ecodes.KEY_7, False),
    "8": (ecodes.KEY_8, False),
    "9": (ecodes.KEY_9, False),
    ")": (ecodes.KEY_0, True),
    "!": (ecodes.KEY_1, True),
    "@": (ecodes.KEY_2, True),
    "#": (ecodes.KEY_3, True),
    "$": (ecodes.KEY_4, True),
    "%": (ecodes.KEY_5, True),
    "^": (ecodes.KEY_6, True),
    "&": (ecodes.KEY_7, True),
    "*": (ecodes.KEY_8, True),
    "(": (ecodes.KEY_9, True),
    " ": (ecodes.KEY_SPACE, False),
    "\n": (ecodes.KEY_ENTER, False),
    "\t": (ecodes.KEY_TAB, False),
    "-": (ecodes.KEY_MINUS, False),
    "_": (ecodes.KEY_MINUS, True),
    "=": (ecodes.KEY_EQUAL, False),
    "+": (ecodes.KEY_EQUAL, True),
    "[": (ecodes.KEY_LEFTBRACE, False),
    "{": (ecodes.KEY_LEFTBRACE, True),
    "]": (ecodes.KEY_RIGHTBRACE, False),
    "}": (ecodes.KEY_RIGHTBRACE, True),
    "\\": (ecodes.KEY_BACKSLASH, False),
    "|": (ecodes.KEY_BACKSLASH, True),
    ";": (ecodes.KEY_SEMICOLON, False),
    ":": (ecodes.KEY_SEMICOLON, True),
    "'": (ecodes.KEY_APOSTROPHE, False),
    '"': (ecodes.KEY_APOSTROPHE, True),
    ",": (ecodes.KEY_COMMA, False),
    "<": (ecodes.KEY_COMMA, True),
    ".": (ecodes.KEY_DOT, False),
    ">": (ecodes.KEY_DOT, True),
    "/": (ecodes.KEY_SLASH, False),
    "?": (ecodes.KEY_SLASH, True),
    "`": (ecodes.KEY_GRAVE, False),
    "~": (ecodes.KEY_GRAVE, True),
}

_NAMED_KEYS = {
    "enter": ecodes.KEY_ENTER,
    "tab": ecodes.KEY_TAB,
    "space": ecodes.KEY_SPACE,
    "up": ecodes.KEY_UP,
    "down": ecodes.KEY_DOWN,
    "left": ecodes.KEY_LEFT,
    "right": ecodes.KEY_RIGHT,
    "home": ecodes.KEY_HOME,
}
_COMBO_MODIFIERS = {"ctrl": ecodes.KEY_LEFTCTRL, "alt": ecodes.KEY_LEFTALT, "shift": ecodes.KEY_LEFTSHIFT}


class TextInjector:
    def __init__(self, delay_s: float = 0.008) -> None:
        self.delay_s = delay_s
        self._ui: UInput | None = None

    def open(self) -> None:
        if self._ui is not None:
            return
        # Broad keymap so grabbed non-hotkey chords (Ctrl+Shift+T, etc.) replay.
        # KEY_MAX / KEY_CNT / 0 are not valid UI_SET_KEYBIT codes.
        key_max = getattr(ecodes, "KEY_MAX", 0x2FF)
        keys = sorted({
            val for name, val in vars(ecodes).items()
            if name.startswith("KEY_") and isinstance(val, int) and 0 < val < key_max
        } | {code for code, _ in _CHAR_MAP.values()})
        self._ui = UInput({ecodes.EV_KEY: keys}, name="WorkShortcuts-uinput")
        log.info("Opened uinput device WorkShortcuts-uinput")

    def close(self) -> None:
        if self._ui is not None:
            self._ui.close()
            self._ui = None

    def __enter__(self) -> TextInjector:
        self.open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _tap(self, code: int, shift: bool = False) -> None:
        assert self._ui is not None
        if shift:
            self._ui.write(ecodes.EV_KEY, _SHIFT, 1)
            self._ui.syn()
            time.sleep(0.02)
        self._ui.write(ecodes.EV_KEY, code, 1)
        self._ui.syn()
        self._ui.write(ecodes.EV_KEY, code, 0)
        self._ui.syn()
        if shift:
            self._ui.write(ecodes.EV_KEY, _SHIFT, 0)
            self._ui.syn()
        if self.delay_s:
            time.sleep(self.delay_s)

    def backspace(self, count: int) -> None:
        if self._ui is None:
            self.open()
        for _ in range(max(0, count)):
            self._tap(ecodes.KEY_BACKSPACE)

    def type_text(self, text: str) -> None:
        self._type(text, secret=False)

    def type_secret(self, text: str) -> None:
        """Type text without putting it on the clipboard or in the log."""
        self._type(text, secret=True)

    def unsupported(self, text: str) -> int:
        """How many characters of `text` this keyboard cannot type."""
        return sum(1 for ch in text if ch != "\r" and _CHAR_MAP.get(ch) is None)

    def tap_named(self, name: str) -> None:
        code = _NAMED_KEYS.get(name)
        if code is None:
            raise ValueError(f"Unknown key {name}")
        if self._ui is None:
            self.open()
        self._tap(code)

    def tap_combo(self, names: list[str]) -> None:
        """Hold the modifiers (``ctrl``, ``alt``, ``shift``), tap the last key, then let go."""
        *mods, key = names
        if key not in _NAMED_KEYS or any(name not in _COMBO_MODIFIERS for name in mods):
            raise ValueError(f"Unknown key combination {'+'.join(names)}")
        if self._ui is None:
            self.open()
        assert self._ui is not None
        held = [_COMBO_MODIFIERS[name] for name in mods]
        for code in held:
            self._ui.write(ecodes.EV_KEY, code, 1)
            self._ui.syn()
            time.sleep(0.02)
        self._tap(_NAMED_KEYS[key])
        for code in reversed(held):
            self._ui.write(ecodes.EV_KEY, code, 0)
            self._ui.syn()

    def _type(self, text: str, *, secret: bool) -> None:
        if not text:
            return
        if self._ui is None:
            self.open()
        unsupported: list[str] = []
        for ch in text:
            # Normalize Windows newlines if present.
            if ch == "\r":
                continue
            mapping = _CHAR_MAP.get(ch)
            if mapping is None:
                unsupported.append(ch)
                continue
            code, shift = mapping
            self._tap(code, shift)
        if unsupported and secret:
            log.warning("Skipped %d unsupported characters during secret inject", len(unsupported))
        elif unsupported:
            unique = "".join(sorted(set(unsupported)))
            log.warning("Skipped unsupported characters during inject: %r", unique)

    def erase_and_type(self, erase_count: int, text: str) -> None:
        self.backspace(erase_count)
        # Pause so the focused app processes deletes before inserts.
        time.sleep(max(0.08, 0.015 * erase_count + 0.04))
        self.type_text(text)

    def emit_key(self, code: int, value: int) -> None:
        """Replay a single evdev key event (0=up, 1=down, 2=repeat)."""
        if self._ui is None:
            self.open()
        assert self._ui is not None
        self._ui.write(ecodes.EV_KEY, code, value)
        self._ui.syn()

    def release_modifiers(self) -> None:
        """Key-up every modifier so EVIOCGRAB cannot leave Alt/Ctrl stuck."""
        if self._ui is None:
            self.open()
        assert self._ui is not None
        for code in _MOD_KEY_CODES:
            self._ui.write(ecodes.EV_KEY, code, 0)
        self._ui.syn()

    def paste_clipboard(self) -> None:
        """Send Ctrl+V (assumes clipboard already set)."""
        if self._ui is None:
            self.open()
        assert self._ui is not None
        self._ui.write(ecodes.EV_KEY, ecodes.KEY_LEFTCTRL, 1)
        self._ui.syn()
        self._tap(ecodes.KEY_V)
        self._ui.write(ecodes.EV_KEY, ecodes.KEY_LEFTCTRL, 0)
        self._ui.syn()

    def paste_text(self, text: str) -> None:
        """Copy via wl-copy and paste with Ctrl+V."""
        if not text:
            return
        from .clipboard import copy_text

        copy_text(text)
        time.sleep(0.05)
        self.paste_clipboard()
