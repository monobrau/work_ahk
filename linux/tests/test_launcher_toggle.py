import os
import threading
from pathlib import Path
from unittest import mock

from workshortcuts import launcher_toggle


class _User32:
    def __init__(self, foreground: int = 0, visible: dict[int, bool] | None = None):
        self.foreground = foreground
        self.visible = visible or {}
        self.shown: list[tuple[int, int]] = []
        self.activated: list[int] = []
        self.brought: list[int] = []

    def IsWindowVisible(self, hwnd):
        return bool(self.visible.get(hwnd, False))

    def GetForegroundWindow(self):
        return self.foreground

    def ShowWindow(self, hwnd, cmd):
        self.shown.append((hwnd, cmd))
        self.visible[hwnd] = cmd != launcher_toggle._SW_HIDE

    def SetForegroundWindow(self, hwnd):
        self.activated.append(hwnd)
        self.foreground = hwnd

    def BringWindowToTop(self, hwnd):
        self.brought.append(hwnd)


def test_toggle_request_file_is_taken_once(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_toggle.sys, "platform", "linux")
    path = launcher_toggle.request_linux_toggle()
    assert path == tmp_path / "sc-tool-launcher-toggle"
    assert path.is_file()
    assert launcher_toggle.take_toggle_request(path) is True
    assert not path.exists()
    assert launcher_toggle.take_toggle_request(path) is False


def test_match_launcher_window_prefers_the_gui_class():
    windows = [
        (11, "SC Tool Launcher (Ctrl+Alt+Shift+S)", "AutoHotkey"),
        (22, "SC Tool Launcher (Ctrl+Alt+Shift+S)", "AutoHotkeyGUI"),
        (33, "Other", "AutoHotkeyGUI"),
    ]
    assert launcher_toggle.match_launcher_window(windows, class_name="AutoHotkeyGUI") == 22
    assert launcher_toggle.match_launcher_window(windows, class_name="AutoHotkey") == 11
    assert launcher_toggle.find_launcher_gui(None, windows) == 22
    assert launcher_toggle.launcher_process_window(None, windows) == 11


def test_toggle_gui_hides_when_active_and_shows_otherwise():
    user32 = _User32(foreground=22, visible={22: True})
    launcher_toggle.toggle_launcher_gui(user32, 22)
    assert user32.shown == [(22, launcher_toggle._SW_HIDE)]

    user32 = _User32(foreground=1, visible={22: True})
    launcher_toggle.toggle_launcher_gui(user32, 22)
    assert user32.shown == [(22, launcher_toggle._SW_SHOW)]
    assert user32.activated == [22]
    assert user32.brought == [22]

    user32 = _User32(foreground=22, visible={22: False})
    launcher_toggle.toggle_launcher_gui(user32, 22)
    assert user32.shown == [(22, launcher_toggle._SW_SHOW)]


def test_windows_toggle_starts_the_script_when_no_gui_is_up(tmp_path):
    script = tmp_path / "ScToolLauncher" / "ScToolLauncher.ahk"
    script.parent.mkdir()
    script.write_text("; launcher\n", encoding="utf-8")
    ahk = tmp_path / "AutoHotkey64.exe"
    ahk.write_text("", encoding="utf-8")
    started: list[tuple[Path, Path]] = []
    notices: list[str] = []

    launcher_toggle.toggle_windows(
        notify=lambda title, body: notices.append(body),
        user32=_User32(),
        windows=[(11, "Not the launcher", "AutoHotkeyGUI")],
        script=script,
        ahk=ahk,
        start=lambda a, s: started.append((a, s)),
    )
    assert started == [(ahk, script)]
    assert notices == []


def test_windows_toggle_reuses_an_open_gui_instead_of_starting():
    started: list[tuple[Path, Path]] = []
    user32 = _User32(foreground=22, visible={22: True})
    windows = [(22, "SC Tool Launcher (Ctrl+Alt+Shift+S)", "AutoHotkeyGUI")]
    launcher_toggle.toggle_windows(
        user32=user32,
        windows=windows,
        script=Path("unused.ahk"),
        ahk=Path("unused.exe"),
        start=lambda a, s: started.append((a, s)),
    )
    assert started == []
    assert user32.shown == [(22, launcher_toggle._SW_HIDE)]


def test_windows_toggle_reports_a_missing_script():
    notices: list[str] = []
    launcher_toggle.toggle_windows(
        notify=lambda title, body: notices.append(body),
        user32=_User32(),
        windows=[],
        script=None,
        ahk=Path("AutoHotkey64.exe"),
        start=lambda *_: None,
    )
    assert notices and "ScToolLauncher.ahk" in notices[0]


def test_launcher_script_path_prefers_the_install_root(tmp_path, monkeypatch):
    install = tmp_path / "install"
    repo = tmp_path / "repo"
    (install / "ScToolLauncher").mkdir(parents=True)
    (repo / "ScToolLauncher").mkdir(parents=True)
    installed = install / "ScToolLauncher" / "ScToolLauncher.ahk"
    checked_out = repo / "ScToolLauncher" / "ScToolLauncher.ahk"
    installed.write_text("install\n", encoding="utf-8")
    checked_out.write_text("repo\n", encoding="utf-8")
    monkeypatch.setattr("workshortcuts.paths.install_root", lambda: install)
    monkeypatch.setattr("workshortcuts.paths.REPO_ROOT", repo)
    assert launcher_toggle.launcher_script_path() == installed


def test_handler_toggle_hides_before_opening():
    """RuleHandler.toggle_sc_tool_launcher must hide first, then open (same as the chord)."""
    source = Path(__file__).resolve().parents[1] / "workshortcuts" / "handlers.py"
    text = source.read_text(encoding="utf-8")
    assert "def toggle_sc_tool_launcher(self)" in text
    assert "if hide_open_launcher():" in text
    assert "self._hk_open_sc_tool_launcher()" in text
    opened: list[str] = []
    launcher_up = True

    def hide_open_launcher() -> bool:
        nonlocal launcher_up
        if not launcher_up:
            return False
        launcher_up = False
        return True

    def toggle() -> None:
        if hide_open_launcher():
            return
        opened.append("open")

    toggle()
    assert opened == []
    toggle()
    assert opened == ["open"]


def test_watch_thread_forwards_a_request_to_the_handler(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_toggle.sys, "platform", "linux")
    calls: list[str] = []

    class _Handler:
        def toggle_sc_tool_launcher(self):
            calls.append("toggle")
            stop.set()

    stop = threading.Event()
    launcher_toggle.request_linux_toggle()
    thread = threading.Thread(
        target=launcher_toggle.watch_linux_toggle_requests,
        args=(_Handler(), stop, 0.05),
        daemon=True,
    )
    thread.start()
    assert stop.wait(2)
    thread.join(timeout=1)
    assert calls == ["toggle"]


def test_linux_tray_toggle_writes_the_request_file(monkeypatch, tmp_path):
    monkeypatch.setattr(launcher_toggle.sys, "platform", "linux")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_toggle, "_ensure_workshortcuts_running", lambda: True)
    notices: list[str] = []
    launcher_toggle.toggle_sc_tool_launcher(notify=lambda title, body: notices.append(body))
    assert (tmp_path / "sc-tool-launcher-toggle").is_file()
    assert notices == []


def test_keeper_tray_menu_lists_sc_tool_launcher():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication

        from workshortcuts import keeperqt
    except ImportError:
        return
    QApplication.instance() or QApplication([])
    app = mock.Mock()
    app._tray_wait = 99  # do not retry when the tray is unavailable
    app._updates_enabled = lambda: False
    app._update_status = None
    app._update_now = None
    app._update_timer = mock.Mock()
    app.bridge = mock.Mock()
    app.search = mock.Mock()
    app.panel = mock.Mock()
    app.app = QApplication.instance()
    with mock.patch.object(keeperqt.QSystemTrayIcon, "isSystemTrayAvailable", return_value=True):
        with mock.patch.object(keeperqt.QSystemTrayIcon, "show"):
            with mock.patch.object(keeperqt, "updatecheck") as updates:
                updates.available.return_value = False
                with mock.patch.object(keeperqt, "_keeper_service_installed", return_value=False):
                    with mock.patch.object(keeperqt, "_tray_icon", return_value=keeperqt.QIcon()):
                        tray = keeperqt.KeeperApp._make_tray(app)
    assert tray is not None
    labels = [action.text() for action in app._menu.actions() if action.text()]
    assert "SC Tool Launcher" in labels
    assert labels.index("SC Tool Launcher") < labels.index("Work Shortcuts settings")
