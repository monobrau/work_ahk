"""Network helpers: public IP fetch and URL opening."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Literal

import requests

from .config import Config

log = logging.getLogger(__name__)

SessionKind = Literal["auto", "wayland", "x11"]


def fetch_public_ip(config: Config) -> str:
    timeout_s = max(config.http_timeout_ms() / 1000.0, 1.0)
    try:
        resp = requests.get("https://api.ipify.org", timeout=timeout_s)
        resp.raise_for_status()
        return resp.text.strip()
    except Exception as exc:
        return f"Error: {exc}"


def _launch_env(session: SessionKind = "auto") -> dict[str, str]:
    """Build an env so URL/path opens hit the session the user is actually in.

    systemd --user often has both WAYLAND_DISPLAY and an xrdp DISPLAY=:10.
    Chromium/Electron (Brave, Edge) follow DISPLAY and will appear on RDP unless
    we force the local Xwayland display for console-side opens.
    """
    env = {k: v for k, v in os.environ.items() if isinstance(v, str)}
    kind = session
    if kind == "auto":
        # Prefer xrdp/X11 when a user-owned high display exists alongside Wayland.
        from .x11inject import find_x11_display

        disp = find_x11_display()
        if disp and env.get("WAYLAND_DISPLAY"):
            # :10+ is typically xrdp; :0/:1 may be local Xwayland — still prefer
            # explicit x11/wayland from the handler when possible.
            try:
                num = int(str(disp).split(":")[-1].split(".")[0])
            except ValueError:
                num = 0
            kind = "x11" if num >= 10 else "wayland"
        elif disp and not env.get("WAYLAND_DISPLAY"):
            kind = "x11"
        else:
            kind = "wayland"

    if kind == "x11":
        from .x11inject import find_x11_display

        disp = find_x11_display() or env.get("DISPLAY") or ":10"
        env["DISPLAY"] = disp
        env.pop("WAYLAND_DISPLAY", None)
        env["GDK_BACKEND"] = "x11"
        env["QT_QPA_PLATFORM"] = "xcb"
        # Avoid portals routing back to the wrong session.
        env.pop("XDG_SESSION_TYPE", None)
    else:
        # Local Plasma/Wayland — never keep xrdp DISPLAY=:10.
        from .dialogs import find_local_xwayland

        env["XDG_SESSION_TYPE"] = "wayland"
        env.pop("GDK_BACKEND", None)
        env.pop("QT_QPA_PLATFORM", None)
        local = find_local_xwayland()
        if local:
            disp, xauth = local
            env["DISPLAY"] = disp
            if xauth:
                env["XAUTHORITY"] = xauth
        elif env.get("WAYLAND_DISPLAY"):
            env.pop("DISPLAY", None)
    return env


def _opener_cmd() -> list[str]:
    """Prefer KDE's opener so links stay in the Plasma session."""
    for name in ("kde-open", "kde-open5", "xdg-open"):
        path = shutil.which(name)
        if path:
            return [path]
    raise RuntimeError("xdg-open/kde-open not found")


def open_url(url: str, session: SessionKind = "auto") -> None:
    if not url:
        raise ValueError("Empty URL")
    cmd = _opener_cmd()
    env = _launch_env(session)
    log.info(
        "Opening URL (%s, DISPLAY=%s): %s",
        session,
        env.get("DISPLAY", ""),
        url,
    )
    subprocess.Popen(
        [*cmd, url],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
        start_new_session=True,
    )


def open_path(path: str, session: SessionKind = "auto") -> bool:
    p = Path(os.path.expanduser(path))
    if not p.exists():
        return False
    open_url(str(p), session=session)
    return True


def open_path_with_fallback(
    primary: str, fallbacks: list[str], session: SessionKind = "auto"
) -> bool:
    if primary and open_path(primary, session=session):
        return True
    for fb in fallbacks:
        if open_path(fb, session=session):
            return True
    return False
