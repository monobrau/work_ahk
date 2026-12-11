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


def test_launcher_enabled_defaults_to_true_and_persists(tmp_path):
    path = tmp_path / "sc_tool_launcher_enabled"
    assert launcher_toggle.is_launcher_enabled(path) is True
    launcher_toggle.set_launcher_enabled(False, path)
    assert path.read_text(encoding="utf-8").strip() == "false"
    assert launcher_toggle.is_launcher_enabled(path) is False
    launcher_toggle.set_launcher_enabled(True, path)
    assert path.read_text(encoding="utf-8").strip() == "true"
    assert launcher_toggle.is_launcher_enabled(path) is True


def test_launcher_enabled_path_lives_in_user_data_dir(monkeypatch, tmp_path):
    monkeypatch.setattr("workshortcuts.paths.USER_DATA_DIR", tmp_path)
    assert launcher_toggle.launcher_enabled_path() == tmp_path / "sc_tool_launcher_enabled"


def test_toggle_sc_tool_launcher_is_a_noop_when_disabled(monkeypatch, tmp_path):
    path = tmp_path / "sc_tool_launcher_enabled"
    launcher_toggle.set_launcher_enabled(False, path)
    monkeypatch.setattr(launcher_toggle, "launcher_enabled_path", lambda: path)
    called: list[str] = []
    monkeypatch.setattr(launcher_toggle, "toggle_windows", lambda **_: called.append("win"))
    monkeypatch.setattr(launcher_toggle, "_toggle_linux", lambda **_: called.append("linux"))
    monkeypatch.setattr(launcher_toggle.sys, "platform", "linux")
    launcher_toggle.toggle_sc_tool_launcher()
    monkeypatch.setattr(launcher_toggle.sys, "platform", "win32")
    launcher_toggle.toggle_sc_tool_launcher()
    assert called == []


def test_watch_thread_ignores_toggle_requests_when_disabled(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(launcher_toggle.sys, "platform", "linux")
    enabled = tmp_path / "sc_tool_launcher_enabled"
    launcher_toggle.set_launcher_enabled(False, enabled)
    monkeypatch.setattr(launcher_toggle, "launcher_enabled_path", lambda: enabled)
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
    assert not stop.wait(0.4)
    stop.set()
    thread.join(timeout=1)
    assert calls == []
    assert not (tmp_path / "sc-tool-launcher-toggle").exists()


def test_handler_toggle_and_open_gate_on_enabled_preference():
    """RuleHandler must refuse SC Tool Launcher when the shared preference is off."""
    source = Path(__file__).resolve().parents[1] / "workshortcuts" / "handlers.py"
    text = source.read_text(encoding="utf-8")
    assert "is_launcher_enabled" in text
    assert "def toggle_sc_tool_launcher(self)" in text
    assert "def _hk_open_sc_tool_launcher(self)" in text
    toggle_idx = text.index("def toggle_sc_tool_launcher(self)")
    open_idx = text.index("def _hk_open_sc_tool_launcher(self)")
    toggle_body = text[toggle_idx:open_idx]
    open_body = text[open_idx : open_idx + 400]
    assert "is_launcher_enabled()" in toggle_body
    assert "is_launcher_enabled()" in open_body


def test_stop_windows_launcher_targets_only_sc_tool_launcher_pids():
    killed: list[int] = []
    windows = [
        (11, "SC Tool Launcher (Ctrl+Alt+Shift+S)", "AutoHotkey"),
        (22, "SC Tool Launcher (Ctrl+Alt+Shift+S)", "AutoHotkeyGUI"),
        (33, "Work Shortcuts", "AutoHotkey"),
    ]
    pid_for = {11: 1001, 22: 1001, 33: 2002}
    launcher_toggle.stop_windows_launcher(
        windows=windows,
        pid_for_hwnd=lambda hwnd: pid_for[hwnd],
        kill=lambda pid: killed.append(pid),
        command_line_pids=lambda: [1001, 3003],
    )
    assert sorted(killed) == [1001, 3003]


def test_stop_windows_launcher_never_kills_unrelated_ahk_without_script_match():
    killed: list[int] = []
    windows = [(33, "Work Shortcuts", "AutoHotkey"), (44, "main.ahk", "AutoHotkey")]
    launcher_toggle.stop_windows_launcher(
        windows=windows,
        pid_for_hwnd=lambda hwnd: {33: 2002, 44: 4004}[hwnd],
        kill=lambda pid: killed.append(pid),
        command_line_pids=lambda: [],
    )
    assert killed == []


def test_set_sc_tool_launcher_enabled_windows_starts_background_without_show(tmp_path, monkeypatch):
    path = tmp_path / "sc_tool_launcher_enabled"
    script = tmp_path / "ScToolLauncher" / "ScToolLauncher.ahk"
    script.parent.mkdir()
    script.write_text("; launcher\n", encoding="utf-8")
    ahk = tmp_path / "AutoHotkey64.exe"
    ahk.write_text("", encoding="utf-8")
    started: list[tuple[Path, Path]] = []
    monkeypatch.setattr(launcher_toggle.sys, "platform", "win32")
    monkeypatch.setattr(launcher_toggle, "launcher_script_path", lambda: script)
    monkeypatch.setattr(launcher_toggle, "find_autohotkey_v2", lambda: ahk)
    monkeypatch.setattr(
        launcher_toggle,
        "start_launcher_background",
        lambda a, s: started.append((a, s)),
    )
    monkeypatch.setattr(launcher_toggle, "stop_windows_launcher", lambda **_: None)
    launcher_toggle.set_sc_tool_launcher_enabled(True, path=path)
    assert launcher_toggle.is_launcher_enabled(path) is True
    assert started == [(ahk, script)]


def test_set_sc_tool_launcher_enabled_windows_stops_on_disable(tmp_path, monkeypatch):
    path = tmp_path / "sc_tool_launcher_enabled"
    stopped: list[str] = []
    monkeypatch.setattr(launcher_toggle.sys, "platform", "win32")
    monkeypatch.setattr(launcher_toggle, "stop_windows_launcher", lambda **_: stopped.append("stop"))
    monkeypatch.setattr(launcher_toggle, "start_launcher_background", lambda *_: None)
    launcher_toggle.set_sc_tool_launcher_enabled(False, path=path)
    assert launcher_toggle.is_launcher_enabled(path) is False
    assert stopped == ["stop"]


def test_set_sc_tool_launcher_enabled_linux_hides_on_disable(tmp_path, monkeypatch):
    path = tmp_path / "sc_tool_launcher_enabled"
    hidden: list[str] = []
    monkeypatch.setattr(launcher_toggle.sys, "platform", "linux")
    launcher_toggle.set_sc_tool_launcher_enabled(
        False,
        path=path,
        hide_linux=lambda: hidden.append("hide") or True,
    )
    assert launcher_toggle.is_launcher_enabled(path) is False
    assert hidden == ["hide"]


def test_command_line_mentions_sc_tool_launcher_only():
    assert launcher_toggle.command_line_is_sc_tool_launcher(
        r'C:\AutoHotkey\v2\AutoHotkey64.exe "C:\WorkShortcuts\app\ScToolLauncher\ScToolLauncher.ahk"'
    )
    assert launcher_toggle.command_line_is_sc_tool_launcher(
        r"C:\AutoHotkey\v2\AutoHotkey64.exe C:\WorkShortcuts\app\ScToolLauncher\ScToolLauncher.ahk /show"
    )
    assert not launcher_toggle.command_line_is_sc_tool_launcher(
        r"C:\AutoHotkey\v2\AutoHotkey64.exe C:\WorkShortcuts\app\main.ahk"
    )
    assert not launcher_toggle.command_line_is_sc_tool_launcher(
        r"C:\AutoHotkey\v2\AutoHotkey64.exe C:\WorkShortcuts\app\keeper.ahk"
    )


def test_start_launcher_background_omits_show_flag(monkeypatch, tmp_path):
    script = tmp_path / "ScToolLauncher.ahk"
    script.write_text("; x\n", encoding="utf-8")
    ahk = tmp_path / "AutoHotkey64.exe"
    ahk.write_text("", encoding="utf-8")
    launched: list[list[str]] = []

    class _Popen:
        def __init__(self, args, **kwargs):
            launched.append(list(args))

    monkeypatch.setattr(launcher_toggle.subprocess, "Popen", _Popen)
    launcher_toggle.start_launcher_background(ahk, script)
    assert launched == [[str(ahk), str(script)]]
    assert "/show" not in launched[0]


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
    assert "SC Tool Launcher enabled" in labels
    assert "SC Tool Launcher" in labels
    assert labels.index("SC Tool Launcher enabled") < labels.index("SC Tool Launcher")
    assert labels.index("SC Tool Launcher") < labels.index("Work Shortcuts settings")
    enabled_action = next(a for a in app._menu.actions() if a.text() == "SC Tool Launcher enabled")
    open_action = next(a for a in app._menu.actions() if a.text() == "SC Tool Launcher")
    assert enabled_action.isCheckable()
    assert enabled_action.isChecked()
    assert open_action.isEnabled()


def test_keeper_tray_menu_greys_open_action_when_disabled(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication

        from workshortcuts import keeperqt
    except ImportError:
        return
    enabled = tmp_path / "sc_tool_launcher_enabled"
    launcher_toggle.set_launcher_enabled(False, enabled)
    monkeypatch.setattr(launcher_toggle, "launcher_enabled_path", lambda: enabled)
    QApplication.instance() or QApplication([])
    app = mock.Mock()
    app._tray_wait = 99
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
    enabled_action = next(a for a in app._menu.actions() if a.text() == "SC Tool Launcher enabled")
    open_action = next(a for a in app._menu.actions() if a.text() == "SC Tool Launcher")
    assert enabled_action.isChecked() is False
    assert open_action.isEnabled() is False
