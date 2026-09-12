"""Inject keystrokes / paste via X11 (xrdp and other X sessions)."""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path

from Xlib import XK, X, display
from Xlib.ext import xtest

log = logging.getLogger(__name__)


def _owned_x_displays() -> list[tuple[int, str]]:
    x11 = Path("/tmp/.X11-unix")
    if not x11.is_dir():
        return []
    owned: list[tuple[int, str]] = []
    for sock in x11.iterdir():
        if not sock.name.startswith("X"):
            continue
        try:
            st = sock.stat()
        except OSError:
            continue
        if st.st_uid != os.getuid():
            continue
        num = sock.name[1:]
        if not num.isdigit():
            continue
        owned.append((int(num), f":{num}"))
    return owned


def _display_number(display_name: str | None) -> int | None:
    if not display_name:
        return None
    raw = str(display_name).lstrip(":").split(".")[0]
    return int(raw) if raw.isdigit() else None


def find_x11_display() -> str | None:
    """Pick an xrdp/remote X11 DISPLAY (:10+). Never local XWayland (:0/:1).

    Local keystrokes already go through evdev. Binding RECORD to the same
    XWayland server double-fires hotstrings in X11/Electron apps.
    """
    owned = _owned_x_displays()
    remote = [x for x in owned if x[0] >= 10]
    if remote:
        remote.sort(reverse=True)
        return remote[0][1]
    env = os.environ.get("DISPLAY")
    num = _display_number(env)
    if num is not None and num >= 10:
        return env
    return None


def find_local_display() -> str | None:
    """Pick a local X11/XWayland DISPLAY for Tk dialogs (avoid xrdp :10)."""
    owned = _owned_x_displays()
    local = [x for x in owned if x[0] < 10]
    if local:
        # Prefer :1 (user XWayland) over root-owned :0 when both exist.
        local.sort(reverse=True)
        return local[0][1]
    env = os.environ.get("DISPLAY")
    if env and not env.lstrip(":").startswith("10"):
        return env
    return None


def xauthority_for_display(display_name: str | None) -> str | None:
    """Return the XAUTHORITY file that can authenticate to display_name."""
    if not display_name:
        return os.environ.get("XAUTHORITY")
    num = display_name.lstrip(":").split(".")[0]
    if num.isdigit() and int(num) >= 10:
        home_auth = Path.home() / ".Xauthority"
        if home_auth.is_file():
            return str(home_auth)
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
    found = sorted(runtime.glob("xauth_*"))
    if found:
        return str(found[0])
    env = os.environ.get("XAUTHORITY")
    return env if env and Path(env).is_file() else None


def apply_xauth_for_display(display_name: str | None) -> None:
    """Point process XAUTHORITY at the cookie file for this DISPLAY."""
    auth = xauthority_for_display(display_name)
    if auth:
        os.environ["XAUTHORITY"] = auth


class X11Injector:
    """Backspace + clipboard paste using XTest (for xrdp / X11 sessions)."""

    def __init__(self, dialogs) -> None:
        self.dialogs = dialogs
        self._dpy: display.Display | None = None
        self._display_name: str | None = None

    def open(self, display_name: str | None = None) -> None:
        name = display_name or find_x11_display()
        if not name:
            raise RuntimeError("No X11 DISPLAY available")
        if self._dpy is not None and self._display_name == name:
            return
        self.close()
        apply_xauth_for_display(name)
        self._dpy = display.Display(name)
        self._display_name = name
        if not self._dpy.has_extension("XTEST"):
            self.close()
            raise RuntimeError(f"XTEST not available on {name}")
        log.info("Opened X11 injector on %s", name)

    def close(self) -> None:
        if self._dpy is not None:
            try:
                self._dpy.close()
            except Exception:
                pass
            self._dpy = None
            self._display_name = None

    def _ensure(self) -> display.Display:
        want = find_x11_display()
        if self._dpy is None or (want and want != self._display_name):
            self.open(want)
        assert self._dpy is not None
        return self._dpy

    def _keycode(self, keysym_name: str) -> int:
        dpy = self._ensure()
        keysym = XK.string_to_keysym(keysym_name)
        if not keysym:
            raise RuntimeError(f"Unknown keysym {keysym_name}")
        code = dpy.keysym_to_keycode(keysym)
        if not code:
            raise RuntimeError(f"No keycode for {keysym_name}")
        return code

    def _tap(self, keycode: int) -> None:
        dpy = self._ensure()
        xtest.fake_input(dpy, X.KeyPress, keycode)
        dpy.sync()
        xtest.fake_input(dpy, X.KeyRelease, keycode)
        dpy.sync()
        time.sleep(0.008)

    def backspace(self, count: int) -> None:
        kc = self._keycode("BackSpace")
        for _ in range(max(0, count)):
            self._tap(kc)

    def paste_clipboard(self) -> None:
        dpy = self._ensure()
        ctrl = self._keycode("Control_L")
        v = self._keycode("v")
        xtest.fake_input(dpy, X.KeyPress, ctrl)
        dpy.sync()
        self._tap(v)
        xtest.fake_input(dpy, X.KeyRelease, ctrl)
        dpy.sync()

    def paste_text(self, text: str) -> None:
        if not text:
            return
        self.dialogs.copy_to_clipboard(text)
        time.sleep(0.05)
        self.paste_clipboard()

    def type_text(self, text: str) -> None:
        # Prefer paste for reliability; keep for API parity.
        self.paste_text(text)
