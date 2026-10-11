import json
import os
import socket
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

from workshortcuts import hyprwatch


class _FakeHyprland:
    """The two Hyprland sockets: commands get a canned reply, events are pushed on demand."""

    def __init__(self, folder: str) -> None:
        self.windows = {}
        self.active = ""
        self.commands: list[str] = []
        self._events: list[socket.socket] = []
        base = Path(folder) / "hypr" / "sig"
        base.mkdir(parents=True)
        self._command_server = self._listen(base / ".socket.sock", self._serve_commands)
        self._event_server = self._listen(base / ".socket2.sock", self._serve_events)

    @staticmethod
    def _listen(path: Path, handler) -> socket.socket:
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(4)
        threading.Thread(target=handler, args=(server,), daemon=True).start()
        return server

    def _serve_commands(self, server: socket.socket) -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                text = conn.recv(4096).decode()
                self.commands.append(text)
                if text == "j/activewindow":
                    window = self.windows.get(self.active)
                    conn.sendall(json.dumps(window if window else {}).encode())
                else:
                    conn.sendall(b"ok")

    def _serve_events(self, server: socket.socket) -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            self._events.append(conn)

    def focus(self, address: str, title="", cls="", pid=0) -> None:
        self.windows[address] = {"address": address, "title": title, "class": cls, "initialClass": cls, "pid": pid}
        self.active = address
        for conn in self._events:
            conn.sendall(f"activewindowv2>>{address[2:]}\n".encode())

    def close(self) -> None:
        self._command_server.close()
        self._event_server.close()
        for conn in self._events:
            conn.close()


def _wait(condition, seconds=3):
    deadline = time.time() + seconds
    while time.time() < deadline and not condition():
        time.sleep(0.01)
    assert condition()


def _tracker(fake_setup=None):
    folder = tempfile.mkdtemp()
    fake = _FakeHyprland(folder)
    if fake_setup:
        fake_setup(fake)
    env = {"XDG_RUNTIME_DIR": folder, "HYPRLAND_INSTANCE_SIGNATURE": "sig"}
    patcher = mock.patch.dict(os.environ, env)
    patcher.start()
    tracker = hyprwatch.HyprlandTracker()
    tracker.start()
    return tracker, fake, patcher


def test_it_reports_the_focused_window_and_follows_focus_changes():
    tracker, fake, patcher = _tracker(lambda f: (f.windows.update({"0xa": {"address": "0xa", "title": "Docs", "class": "brave", "initialClass": "brave", "pid": 11}}), setattr(f, "active", "0xa")))
    try:
        assert tracker.running
        assert (tracker.current().caption, tracker.current().resource_class, tracker.current_id()) == ("Docs", "brave", "0xa")
        _wait(lambda: len(fake._events) == 1)
        fake.focus("0xb", "Remote", "remmina", 22)
        _wait(lambda: tracker.current_id() == "0xb")
        assert tracker.current().resource_class == "remmina" and tracker.target().pid == 22
    finally:
        patcher.stop()
        fake.close()


def test_our_own_windows_are_never_the_fill_target_and_focus_can_return():
    tracker, fake, patcher = _tracker(lambda f: (f.windows.update({"0xa": {"address": "0xa", "title": "ScreenConnect", "class": "java", "initialClass": "java", "pid": 11}}), setattr(f, "active", "0xa")))
    try:
        tracker.add_own_pid(99)
        _wait(lambda: len(fake._events) == 1)
        fake.focus("0xp", "Keeper Fill", "python3", 99)
        _wait(lambda: tracker.current_id() == "0xp")
        assert tracker.current_is_ours()
        assert tracker.target().pid == 11  # the panel does not replace the app behind it

        def give_back():
            fake.focus("0xa", "ScreenConnect", "java", 11)

        threading.Timer(0.1, give_back).start()
        assert tracker.activate_target() is True
        assert "dispatch focuswindow address:0xa" in fake.commands
    finally:
        patcher.stop()
        fake.close()


def test_nothing_focused_keeps_the_last_answer_and_no_hyprland_means_not_running():
    tracker, fake, patcher = _tracker(lambda f: (f.windows.update({"0xa": {"address": "0xa", "title": "T", "class": "c", "initialClass": "c", "pid": 5}}), setattr(f, "active", "0xa")))
    try:
        fake.active = ""
        tracker._refresh()
        assert tracker.current_id() == "0xa"
    finally:
        patcher.stop()
        fake.close()
    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("HYPRLAND_INSTANCE_SIGNATURE", None)
        idle = hyprwatch.HyprlandTracker()
        idle.start()
        assert not idle.running and idle.current() is None
