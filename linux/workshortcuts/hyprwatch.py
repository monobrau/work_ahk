"""Follow the focused window on Hyprland.

Hyprland announces every focus change on an event socket and answers queries on a command
socket, both under ``$XDG_RUNTIME_DIR/hypr/<instance>/``. This offers the same calls as the
KWin tracker in ``kwinwatch``, so the rest of the daemon does not care which one runs.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
from pathlib import Path

from .keeperfill import WindowInfo

log = logging.getLogger(__name__)

_FOCUS_EVENTS = ("activewindowv2>>", "windowtitlev2>>")


def _socket_path(name: str) -> str:
    runtime = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    return str(Path(runtime) / "hypr" / os.environ.get("HYPRLAND_INSTANCE_SIGNATURE", "") / name)


def _command(text: str, timeout: float = 1.0) -> str:
    """Send one command to Hyprland and return its reply."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(_socket_path(".socket.sock"))
        sock.sendall(text.encode())
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode(errors="replace")


class HyprlandTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._current: tuple[WindowInfo, str] | None = None
        self._target: tuple[WindowInfo, str] | None = None
        self._running = False
        self._own_pids: set[int] = {os.getpid()}

    @property
    def running(self) -> bool:
        return self._running

    def add_own_pid(self, pid: int) -> None:
        """Windows of a child process (the Qt panel) count as ours, not as a fill target."""
        with self._lock:
            self._own_pids.add(pid)

    def start(self) -> None:
        if self._running or not os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
            return
        try:
            self._refresh()
        except (OSError, ValueError):
            log.warning("Could not reach Hyprland; window tracking is off", exc_info=True)
            return
        self._running = True
        threading.Thread(target=self._watch, name="hypr-active", daemon=True).start()
        log.info("Hyprland window tracking is running")

    def current(self) -> WindowInfo | None:
        with self._lock:
            return self._current[0] if self._current else None

    def current_id(self) -> str | None:
        """Hyprland's address for the focused window, which changes whenever focus moves."""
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
        if not self._running or target is None or not target[1].startswith("0x"):
            return False
        try:
            _command(f"dispatch focuswindow address:{target[1]}")
        except OSError:
            return False
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if not self.current_is_ours():
                return True
            time.sleep(0.02)
        return False

    def _refresh(self) -> None:
        reply = _command("j/activewindow").strip()
        data = json.loads(reply) if reply.startswith("{") else {}
        address = str(data.get("address") or "")
        if not address:
            return  # nothing has focus; keep the last answer
        info = WindowInfo(
            caption=str(data.get("title") or ""),
            resource_class=str(data.get("class") or ""),
            resource_name=str(data.get("initialClass") or ""),
            pid=int(data.get("pid") or 0),
        )
        with self._lock:
            first = self._current is None
            self._current = (info, address)
            if info.pid not in self._own_pids:
                self._target = (info, address)
        if first:
            log.info("Hyprland window tracking saw its first focus change (class %s)", info.resource_class or "unknown")

    def _watch(self) -> None:
        while True:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    sock.connect(_socket_path(".socket2.sock"))
                    buffer = ""
                    while True:
                        data = sock.recv(65536)
                        if not data:
                            break
                        buffer += data.decode(errors="replace")
                        *lines, buffer = buffer.split("\n")
                        if any(line.startswith(_FOCUS_EVENTS) for line in lines):
                            self._refresh()
            except (OSError, ValueError):
                log.debug("Hyprland event stream dropped", exc_info=True)
            time.sleep(1.0)
