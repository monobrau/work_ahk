"""Daemon side of the Qt Keeper Fill window (``keeperqt``).

The Qt process is a child of the daemon. They talk with one JSON object per line over
the child's stdin and stdout, so vault data stays off the session bus. Nothing here
logs record values.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .keeperfill import VaultRecord
from .keepervault import KeeperError
from .paths import LINUX_ROOT

log = logging.getLogger(__name__)

_MAX_HITS = 200
_FILL_KINDS = {"username", "password", "totp", "url", "paste"}
_MAX_PASTE = 4000
_RESTARTS = 3  # crashes allowed within _RESTART_WINDOW_S before giving up
_RESTART_WINDOW_S = 600


def take_show_request(path: Path) -> bool:
    """True once, when the start-menu launcher has asked Keeper Fill to open."""
    if not path.is_file():
        return False
    try:
        path.unlink()
    except OSError:
        return False
    return True


def record_view(record: VaultRecord) -> dict[str, Any]:
    return {
        "uid": record.uid,
        "title": record.title,
        "login": record.login,
        "password": record.password,
        "url": record.url,
        "notes": record.notes,
        "has_totp": bool(record.totp),
    }


def _qt_platform(env: dict[str, str], display: str | None, xauthority: str | None) -> None:
    """Choose the Qt platform for the tray icon and the windows.

    On Hyprland the bar shows StatusNotifier icons, and Qt only registers one when it is a
    Wayland client. Forcing X11 leaves the icon with no tray to join. KDE still uses X11,
    because KWin keeps an X11 window on top and out of the way, and does not do that for Wayland.
    """
    if sys.platform == "win32":
        return
    if env.get("HYPRLAND_INSTANCE_SIGNATURE") and env.get("WAYLAND_DISPLAY"):
        env["QT_QPA_PLATFORM"] = "wayland"
        return
    env["QT_QPA_PLATFORM"] = "xcb"
    if display:
        env["DISPLAY"] = display
    if xauthority:
        env["XAUTHORITY"] = xauthority


class KeeperUI:
    def __init__(self, service: Any, handler: Any, display: str | None, xauthority: str | None) -> None:
        self._service = service
        self._handler = handler
        self._display = display
        self._xauthority = xauthority
        self._proc: subprocess.Popen[str] | None = None
        self._stopping = False
        self._crashes: list[float] = []
        self._write_lock = threading.Lock()
        self.panel_open = False
        self._notice_lock = threading.Lock()
        self._notice_serial = 0
        self._notice_clicked = threading.Event()

    @property
    def pid(self) -> int:
        return self._proc.pid if self._proc is not None else 0

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self) -> bool:
        try:
            import PySide6  # noqa: F401
        except ImportError:
            log.info("PySide6 is not installed; Keeper Fill will use the Tk panel")
            return False
        env = os.environ.copy()
        env["PYTHONPATH"] = str(LINUX_ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        _qt_platform(env, self._display, self._xauthority)
        try:
            self._proc = subprocess.Popen(
                [sys.executable, "-m", "workshortcuts.keeperqt"],
                cwd=str(LINUX_ROOT),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            log.exception("Could not start the Keeper Fill window")
            return False
        from .kwinwatch import tracker

        tracker.add_own_pid(self._proc.pid)
        self._service.on_forget = self.clear_panel
        self._service.panel_is_open = lambda: self.panel_open
        threading.Thread(target=self._serve, name="keeper-ui", daemon=True).start()
        threading.Thread(target=self._log_stderr, args=(self._proc,), name="keeper-ui-err", daemon=True).start()
        if sys.platform != "win32":
            threading.Thread(target=self._watch_show_requests, name="keeper-show", daemon=True).start()
        log.info("Keeper Fill window started (tray icon and panel)")
        return True

    @staticmethod
    def _log_stderr(proc: subprocess.Popen[str]) -> None:
        """An unread stderr pipe would stall the window, and pythonw would hide the crash."""
        if proc.stderr is None:
            return
        for line in proc.stderr:
            text = line.strip()
            if text:
                log.warning("Keeper Fill window: %s", text[:400])

    def stop(self) -> None:
        self._stopping = True
        proc = self._proc
        if proc is None:
            return
        try:
            proc.terminate()
        except OSError:
            pass

    def show_search(self) -> None:
        self._send({"cmd": "show_search"})

    def _watch_show_requests(self) -> None:
        """The start-menu launcher touches this file. Open search, including when already running."""
        from .paths import keeper_show_request

        path = keeper_show_request()
        while not self._stopping:
            if take_show_request(path):
                self.show_search()
            time.sleep(0.4)

    def toggle_search(self) -> None:
        self._send({"cmd": "search"})

    def notify(self, title: str, body: str, wait_s: float = 0) -> bool:
        """Show a tray message. With ``wait_s`` it waits that long and says whether it was clicked."""
        with self._notice_lock:
            self._notice_serial += 1
            token = self._notice_serial
            clicked = self._notice_clicked = threading.Event()
        self._send({"cmd": "notice", "title": title, "body": body, "token": token})
        return bool(wait_s) and clicked.wait(wait_s)

    def show_record(self, record: VaultRecord) -> None:
        self._send({"cmd": "record", "record": record_view(record)})

    def show_panel(self) -> None:
        self._send({"cmd": "panel"})

    def toggle_panel(self) -> None:
        self._send({"cmd": "toggle"})

    def show_setup(self) -> None:
        self._send({"cmd": "setup"})

    def clear_panel(self) -> None:
        """Blank the panel and hide it. The service has already dropped the record."""
        self.panel_open = False
        self._send({"cmd": "clear"})

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        """Answer one request from the window. Returns the reply without its id."""
        op = request.get("op")
        try:
            if op == "search":
                term = str(request.get("term") or "")[:200]
                hits = self._service.ui_search(term)
                return {
                    "ok": True,
                    "hits": [[hit.uid, hit.title, hit.folder, hit.login] for hit in hits[:_MAX_HITS]],
                    "truncated": len(hits) > _MAX_HITS,
                    "syncing": self._service.ui_syncing(),
                }
            if op == "status":
                return {"ok": True, "syncing": self._service.ui_syncing()}
            if op == "active":
                record = self._service.ui_active()
                return {"ok": True, "record": record_view(record) if record is not None else None}
            if op == "open":
                return {"ok": True, "record": record_view(self._service.ui_open(str(request.get("uid") or "")))}
            if op == "history":
                return {"ok": True, "revisions": self._service.ui_history()}
            if op == "revision":
                index = request.get("index")
                if not isinstance(index, int) or isinstance(index, bool) or index < 0:
                    return {"ok": False, "error": "Unknown revision"}
                return {"ok": True, "record": record_view(self._service.ui_use_revision(index))}
            if op == "totp":
                code = self._service.ui_totp()
                return {"ok": bool(code), "code": code, "remaining": 30 - int(time.time()) % 30}
            if op == "fill":
                which = str(request.get("which") or "")
                if which not in _FILL_KINDS:
                    return {"ok": False, "error": "Unknown fill"}
                self._service.ui_fill(self._handler, which)
                return {"ok": True}
            if op == "edit":
                return {"ok": True, "totp": self._service.ui_totp_secret(str(request.get("uid") or ""))}
            if op == "folders":
                return {"ok": True, "folders": self._service.ui_folders()}
            if op in ("save", "new"):
                changes = request.get("changes")
                if not isinstance(changes, dict):
                    return {"ok": False, "error": "No changes were sent"}
                if op == "save":
                    record = self._service.ui_save(str(request.get("uid") or ""), changes)
                else:
                    record = self._service.ui_add(changes, str(request.get("folder") or ""))
                return {"ok": True, "record": record_view(record)}
            if op == "touch":
                self._service.ui_touch()
                return {"ok": True}
            if op == "paste_text":
                self._service.ui_set_paste(str(request.get("text") or "")[:_MAX_PASTE])
                return {"ok": True}
            if op == "paste_mode":
                self._service.ui_set_paste_mode(bool(request.get("use_box")))
                return {"ok": True}
            if op == "key_delay":
                if "ms" in request:
                    return {"ok": True, "ms": self._service.ui_set_key_delay_ms(request.get("ms"))}
                return {"ok": True, "ms": self._service.ui_key_delay_ms()}
            if op == "panel":
                visible = bool(request.get("visible"))
                self.panel_open = visible
                if visible:
                    self._service.ui_touch()  # a panel brought back should not expire from time spent hidden
                return {"ok": True}
            if op == "clicked":
                if request.get("token") == self._notice_serial:
                    self._notice_clicked.set()
                return {"ok": True}
            if op == "login":
                self._service.ui_login()
                return {"ok": True}
        except KeeperError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception:
            log.exception("Keeper Fill window request failed (%s)", op)
            return {"ok": False, "error": "Request failed. See the daemon log."}
        return {"ok": False, "error": "Unknown request"}

    def _serve(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        for line in proc.stdout:
            try:
                request = json.loads(line)
            except ValueError:
                continue
            if isinstance(request, dict) and "id" in request:
                threading.Thread(target=self._answer, args=(request,), daemon=True).start()
        self.panel_open = False
        code = proc.wait()
        if self._stopping:
            return
        if code == 0:
            # "Hide tray icon" quits the window on purpose.
            log.warning("Keeper Fill window closed; falling back to the Tk panel")
            return
        now = time.monotonic()
        self._crashes = [t for t in self._crashes if now - t < _RESTART_WINDOW_S] + [now]
        if len(self._crashes) > _RESTARTS:
            log.warning("Keeper Fill window keeps stopping (exit code %s); falling back to the Tk panel", code)
            return
        log.warning("Keeper Fill window stopped unexpectedly (exit code %s); restarting it", code)
        time.sleep(2)
        if not self._stopping and not self.start():
            log.warning("Could not restart the Keeper Fill window; falling back to the Tk panel")

    def _answer(self, request: dict[str, Any]) -> None:
        reply = self.handle(request)
        reply["id"] = request["id"]
        self._send(reply)

    def _send(self, payload: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            return
        with self._write_lock:
            try:
                proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
                proc.stdin.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass
