"""Active window title for Native App Filler matching."""

from __future__ import annotations

from pathlib import Path

from .keeperfill import WindowInfo


def parse_kwin_query(text: str) -> WindowInfo:
    wanted = {
        "caption": "caption",
        "resourceclass": "resource_class",
        "resourcename": "resource_name",
        "desktopfile": "desktop_file",
        "pid": "pid",
    }
    values: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        field = wanted.get(key.strip().casefold())
        if field:
            values[field] = value.strip()
    return WindowInfo(
        caption=values.get("caption", ""),
        resource_class=values.get("resource_class", ""),
        resource_name=values.get("resource_name", ""),
        desktop_file=values.get("desktop_file", ""),
        pid=_pid(values.get("pid", "")),
    )


def is_screenconnect_client(info: WindowInfo, cmdline: str | None = None) -> bool:
    """True when the focused window is the local ScreenConnect Java client."""
    hay = " ".join(info.match_fields()).casefold()
    if "screenconnect" in hay or "connectwisecontrol" in hay:
        return True
    if cmdline is None and info.pid:
        cmdline = _cmdline(info.pid)
    text = (cmdline or "").casefold()
    return "screenconnect" in text or "com.screenconnect.client" in text


def _pid(raw: str) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def _cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace")


def active_window(session: str, display_name: str | None = None) -> WindowInfo:
    if session == "x11":
        return _x11_window(display_name)
    # KWin's queryWindowInfo is a click-to-pick tool, so ask the focus tracker instead.
    from .kwinwatch import tracker

    if tracker.running:
        info = tracker.target()
        if info is not None and any(info.match_fields()):
            return info
    return _x11_window(display_name)


def _x11_window(display_name: str | None) -> WindowInfo:
    try:
        from Xlib import X, display as Xdisplay

        from .x11inject import apply_xauth_for_display, find_local_display, find_x11_display
    except Exception:
        return WindowInfo()
    name = display_name or find_x11_display() or find_local_display()
    if not name:
        return WindowInfo()
    apply_xauth_for_display(name)
    try:
        dpy = Xdisplay.Display(name)
    except Exception:
        return WindowInfo()
    try:
        root = dpy.screen().root
        active = dpy.intern_atom("_NET_ACTIVE_WINDOW")
        prop = root.get_full_property(active, X.AnyPropertyType)
        if not prop or not prop.value:
            return WindowInfo()
        win = dpy.create_resource_object("window", int(prop.value[0]))
        caption = _window_name(dpy, win)
        wm_class = win.get_wm_class() or ("", "")
        return WindowInfo(
            caption=caption,
            resource_name=str(wm_class[0] or ""),
            resource_class=str(wm_class[1] or ""),
        )
    except Exception:
        return WindowInfo()
    finally:
        try:
            dpy.close()
        except Exception:
            pass


def active_x_window(display_name: str | None) -> int:
    """Return the X id of the focused window, or 0."""
    dpy = _open_display(display_name)
    if dpy is None:
        return 0
    try:
        from Xlib import X

        root = dpy.screen().root
        active = dpy.intern_atom("_NET_ACTIVE_WINDOW")
        prop = root.get_full_property(active, X.AnyPropertyType)
        if not prop or not prop.value:
            return 0
        return int(prop.value[0])
    except Exception:
        return 0
    finally:
        _close_display(dpy)


def x_related_ids(display_name: str | None, xid: int) -> set[int]:
    """The window and its ancestors, so a focused frame still matches the popup."""
    if not xid:
        return set()
    dpy = _open_display(display_name)
    if dpy is None:
        return {xid}
    try:
        root_id = dpy.screen().root.id
        found = {int(xid)}
        current = dpy.create_resource_object("window", int(xid))
        while current.id != root_id:
            parent = current.query_tree().parent
            if parent is None or parent.id in found or parent.id == root_id:
                break
            found.add(parent.id)
            current = parent
        return found
    except Exception:
        return {int(xid)}
    finally:
        _close_display(dpy)


def activate_x_window(display_name: str | None, xid: int) -> None:
    """Ask the window manager to focus this window before keystrokes are sent."""
    if not xid:
        return
    dpy = _open_display(display_name)
    if dpy is None:
        return
    try:
        from Xlib import X
        from Xlib.protocol.event import ClientMessage

        root = dpy.screen().root
        win = dpy.create_resource_object("window", int(xid))
        atom = dpy.intern_atom("_NET_ACTIVE_WINDOW")
        message = ClientMessage(window=win, client_type=atom, data=(32, [2, X.CurrentTime, 0, 0, 0]))
        root.send_event(
            message,
            event_mask=X.SubstructureRedirectMask | X.SubstructureNotifyMask,
        )
        dpy.flush()
    except Exception:
        return
    finally:
        _close_display(dpy)


def _open_display(display_name: str | None):
    try:
        from Xlib import display as Xdisplay

        from .x11inject import apply_xauth_for_display, find_local_display, find_x11_display
    except Exception:
        return None
    name = display_name or find_x11_display() or find_local_display()
    if not name:
        return None
    apply_xauth_for_display(name)
    try:
        return Xdisplay.Display(name)
    except Exception:
        return None


def _close_display(dpy: object) -> None:
    try:
        dpy.close()
    except Exception:
        pass


def _window_name(dpy: object, win: object) -> str:
    utf8 = dpy.intern_atom("_NET_WM_NAME")
    utf8_type = dpy.intern_atom("UTF8_STRING")
    prop = win.get_full_property(utf8, utf8_type)
    if prop is not None and prop.value:
        raw = prop.value
        if isinstance(raw, bytes):
            return raw.decode("utf-8", "replace")
        return str(raw)
    name = win.get_wm_name() or ""
    if isinstance(name, bytes):
        return name.decode("utf-8", "replace")
    return str(name)
