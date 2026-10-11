"""Follow the focused window on KDE Wayland without KWin's click-to-pick query.

``qdbus ... queryWindowInfo`` waits for the user to click a window, which stalls a
hotkey and takes focus. Instead a tiny KWin script reports each focus change to
this process over D-Bus, and hotkeys read the remembered answer instantly.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from pathlib import Path

from .keeperfill import WindowInfo

log = logging.getLogger(__name__)

BUS_NAME = "org.workshortcuts.ActiveWindow"
OBJECT_PATH = "/ActiveWindow"
INTERFACE = "org.workshortcuts.ActiveWindow"
WATCH_PLUGIN = "workshortcuts-active-window"
ACTIVATE_PLUGIN = "workshortcuts-activate-window"
_UUID = re.compile(r"^\{[0-9a-fA-F-]{36}\}$")

_XML = f"""
<node>
  <interface name="{INTERFACE}">
    <method name="Update">
      <arg type="s" name="caption" direction="in"/>
      <arg type="s" name="resource_class" direction="in"/>
      <arg type="s" name="resource_name" direction="in"/>
      <arg type="s" name="desktop_file" direction="in"/>
      <arg type="s" name="pid" direction="in"/>
      <arg type="s" name="window_id" direction="in"/>
    </method>
  </interface>
</node>
"""

_WATCH_SCRIPT = f"""
function report(w) {{
    if (!w) {{ return; }}
    callDBus("{BUS_NAME}", "{OBJECT_PATH}", "{INTERFACE}", "Update",
        String(w.caption), String(w.resourceClass), String(w.resourceName),
        String(w.desktopFileName), String(w.pid), String(w.internalId));
}}
workspace.windowActivated.connect(report);
report(workspace.activeWindow);
"""


def _activate_script(window_id: str) -> str:
    return (
        "var wanted = %r;\n"
        "var all = workspace.windowList();\n"
        "for (var i = 0; i < all.length; i++) {\n"
        "    if (String(all[i].internalId) === wanted) { workspace.activeWindow = all[i]; break; }\n"
        "}\n"
    ) % window_id


class ActiveWindowTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._current: tuple[WindowInfo, str] | None = None
        self._target: tuple[WindowInfo, str] | None = None
        self._running = False
        self._conn = None
        self._own_pids: set[int] = {os.getpid()}

    @property
    def running(self) -> bool:
        return self._running

    def add_own_pid(self, pid: int) -> None:
        """Windows of a child process (the Qt panel) count as ours, not as a fill target."""
        with self._lock:
            self._own_pids.add(pid)

    def start(self) -> None:
        if self._running or os.environ.get("XDG_SESSION_TYPE", "").lower() != "wayland":
            return
        try:
            import gi

            gi.require_version("Gio", "2.0")
            from gi.repository import Gio, GLib  # noqa: F401
        except Exception:
            log.info("PyGObject is not available; falling back to X11 focus tracking")
            return
        started = threading.Event()
        threading.Thread(target=self._serve, args=(started,), name="kwin-active", daemon=True).start()
        started.wait(timeout=3)

    def current(self) -> WindowInfo | None:
        with self._lock:
            return self._current[0] if self._current else None

    def current_id(self) -> str | None:
        """KWin's id for the focused window, which changes whenever focus moves."""
        with self._lock:
            return self._current[1] if self._current else None

    def target(self) -> WindowInfo | None:
        """The last focused window that does not belong to this program."""
        with self._lock:
            return self._target[0] if self._target else None

    def current_is_ours(self) -> bool:
        with self._lock:
            return bool(self._current and self._current[0].pid in self._own_pids)

    def activate_target(self) -> bool:
        """Give focus back to the app behind our popup. Returns True once focus moved."""
        with self._lock:
            target = self._target
        if not self._running or target is None or not _UUID.fullmatch(target[1]):
            return False
        path = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / "workshortcuts-activate.js"
        path.write_text(_activate_script(target[1]), encoding="utf-8")
        self._run_script(path, ACTIVATE_PLUGIN)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if not self.current_is_ours():
                return True
            time.sleep(0.02)
        return False

    def _record(self, caption: str, resource_class: str, resource_name: str, desktop: str, pid: str, wid: str) -> None:
        try:
            pid_number = int(pid)
        except ValueError:
            pid_number = 0
        info = WindowInfo(
            caption=caption,
            resource_class=resource_class,
            resource_name=resource_name,
            desktop_file=desktop,
            pid=pid_number,
        )
        with self._lock:
            first = self._current is None
            self._current = (info, wid)
            if pid_number not in self._own_pids:
                self._target = (info, wid)
        if first:
            log.info("KDE window tracking saw its first focus change (class %s)", resource_class or "unknown")

    def _serve(self, started: threading.Event) -> None:
        from gi.repository import Gio, GLib

        try:
            conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            node = Gio.DBusNodeInfo.new_for_xml(_XML)

            def on_call(_conn, _sender, _path, _iface, method, params, invocation):
                if method == "Update":
                    self._record(*params.unpack())
                invocation.return_value(None)

            conn.register_object(OBJECT_PATH, node.interfaces[0], on_call, None, None)
            self._conn = conn

            def on_name(_conn, _name):
                self._running = True
                self._load_watcher()
                started.set()

            def on_lost(_conn, _name):
                started.set()

            Gio.bus_own_name_on_connection(conn, BUS_NAME, Gio.BusNameOwnerFlags.NONE, on_name, on_lost)
            GLib.MainLoop().run()
        except Exception:
            log.exception("Could not start KDE window tracking")
            started.set()

    def _kwin(self, method: str, params, callback=None) -> None:
        from gi.repository import Gio

        self._conn.call(
            "org.kde.KWin",
            "/Scripting",
            "org.kde.kwin.Scripting",
            method,
            params,
            None,
            Gio.DBusCallFlags.NONE,
            5000,
            None,
            callback,
        )

    def _load_watcher(self) -> None:
        from gi.repository import GLib

        path = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / "workshortcuts-active-window.js"
        path.write_text(_WATCH_SCRIPT, encoding="utf-8")

        def after_start(_source, result, _data=None):
            try:
                self._conn.call_finish(result)
                log.info("KDE window tracking is running")
            except Exception:
                log.warning("Could not start the KWin window watcher", exc_info=True)

        def after_load(_source, result, _data=None):
            try:
                self._conn.call_finish(result)
            except Exception:
                log.warning("Could not load the KWin window watcher", exc_info=True)
                return
            self._kwin("start", None, after_start)

        def after_unload(_source, result, _data=None):
            try:
                self._conn.call_finish(result)
            except Exception:
                pass
            self._kwin("loadScript", GLib.Variant("(ss)", (str(path), WATCH_PLUGIN)), after_load)

        self._kwin("unloadScript", GLib.Variant("(s)", (WATCH_PLUGIN,)), after_unload)

    def _run_script(self, path: Path, plugin: str) -> None:
        from gi.repository import Gio, GLib

        def call(method: str, params) -> None:
            self._conn.call_sync(
                "org.kde.KWin",
                "/Scripting",
                "org.kde.kwin.Scripting",
                method,
                params,
                None,
                Gio.DBusCallFlags.NONE,
                3000,
                None,
            )

        try:
            call("unloadScript", GLib.Variant("(s)", (plugin,)))
        except Exception:
            pass
        try:
            call("loadScript", GLib.Variant("(ss)", (str(path), plugin)))
            call("start", None)
        except Exception:
            log.warning("Could not run the KWin focus script", exc_info=True)
        finally:
            try:
                call("unloadScript", GLib.Variant("(s)", (plugin,)))
            except Exception:
                pass


def _make_tracker():
    """The focus tracker for this desktop: Hyprland's when it is running, else KWin's."""
    if os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
        from .hyprwatch import HyprlandTracker

        return HyprlandTracker()
    return ActiveWindowTracker()


tracker = _make_tracker()
