import os
import tempfile
from pathlib import Path
from unittest import mock

from workshortcuts.keeperfill import VaultRecord
from workshortcuts.keeperui import KeeperUI, _qt_platform, record_view, take_show_request
from workshortcuts.paths import keeper_show_request
from workshortcuts.keepervault import KeeperError, SearchHit


class FakeService:
    def __init__(self) -> None:
        self.filled: list[str] = []
        self.syncing = False
        self.hits = [SearchHit(uid="Abcdefghij%03d" % number, title="Record %d" % number) for number in range(250)]

    def ui_search(self, term: str):
        if term == "boom":
            raise KeeperError("Keeper is not logged in.")
        return self.hits

    def ui_syncing(self) -> bool:
        return self.syncing

    def ui_open(self, uid: str):
        return VaultRecord(uid, "Zoom", "ada", "hunter2-test", "https://z.example", "", {}, [], notes="note")

    def ui_totp(self) -> str:
        return "123456"

    def ui_fill(self, handler, which: str) -> None:
        self.filled.append(which)

    def ui_set_paste(self, text: str) -> None:
        self.paste = text

    def ui_set_paste_mode(self, use_box: bool) -> None:
        self.use_box = use_box

    def ui_key_delay_ms(self) -> int:
        return getattr(self, "delay", 35)

    def ui_set_key_delay_ms(self, ms: int) -> int:
        self.delay = ms
        return ms

    def ui_touch(self) -> None:
        pass


def _ui() -> KeeperUI:
    return KeeperUI(FakeService(), object(), None, None)


def test_search_is_capped_and_flags_truncation():
    reply = _ui().handle({"op": "search", "term": "rec"})
    assert reply["ok"] and len(reply["hits"]) == 200 and reply["truncated"]


def test_the_search_window_is_told_while_the_vault_is_syncing():
    ui = _ui()
    assert ui.handle({"op": "status"}) == {"ok": True, "syncing": False}
    ui._service.syncing = True
    assert ui.handle({"op": "status"}) == {"ok": True, "syncing": True}
    assert ui.handle({"op": "search", "term": "rec"})["syncing"] is True


def test_login_errors_reach_the_window_as_text():
    reply = _ui().handle({"op": "search", "term": "boom"})
    assert reply == {"ok": False, "error": "Keeper is not logged in."}


def test_open_returns_the_record_for_the_panel_and_repr_stays_hidden():
    reply = _ui().handle({"op": "open", "uid": "Abcdefghij001"})
    assert reply["record"]["login"] == "ada" and reply["record"]["notes"] == "note"
    assert reply["record"]["has_totp"] is False
    assert "hunter2-test" not in repr(VaultRecord("u", "t", "ada", "hunter2-test", "", "", {}, []))


def test_a_hidden_fill_panel_keeps_its_record_past_the_idle_limit():
    from workshortcuts.keeperservice import KeeperService

    class _Config:
        def get(self, section, key, default=""):
            return default

        def get_int(self, section, key, default=0):
            return 5

    service = KeeperService(_Config())
    service._active = VaultRecord("Abcdefghijklmnopqr1234", "Zoom", "ada", "pw", "", "", {}, [])
    service._touched = 1000.0
    service.panel_is_open = lambda: False
    assert service.expire_if_idle(now=1000.0 + 301) is False
    assert service._active is not None
    service.panel_is_open = lambda: True
    assert service.expire_if_idle(now=1000.0 + 301) is True
    assert service._active is None


def test_showing_the_panel_restarts_the_idle_clock():
    ui = _ui()
    calls: list[bool] = []
    ui._service.ui_touch = lambda: calls.append(True)
    ui.handle({"op": "panel", "visible": True})
    assert calls == [True]
    ui.handle({"op": "panel", "visible": False})
    assert calls == [True]


def test_fill_only_accepts_known_kinds_and_panel_state_is_tracked():
    ui = _ui()
    assert ui.handle({"op": "fill", "which": "password"}) == {"ok": True}
    assert ui.handle({"op": "fill", "which": "rm -rf"})["ok"] is False
    assert ui._service.filled == ["password"]
    ui.handle({"op": "panel", "visible": True})
    assert ui.panel_open
    assert ui.handle({"op": "totp"})["code"] == "123456"
    assert record_view(VaultRecord("u", "t", "", "", "", "JBSWY3DP", {}, []))["has_totp"] is True


def test_the_paste_box_text_reaches_the_daemon_and_can_be_filled():
    ui = _ui()
    assert ui.handle({"op": "paste_text", "text": "x" * 5000}) == {"ok": True}
    assert len(ui._service.paste) == 4000
    assert ui.handle({"op": "fill", "which": "paste"}) == {"ok": True}
    assert ui._service.filled == ["paste"]
    assert ui.handle({"op": "paste_mode", "use_box": True}) == {"ok": True}
    assert ui._service.use_box is True


def test_the_character_delay_is_read_and_saved():
    ui = _ui()
    assert ui.handle({"op": "key_delay"}) == {"ok": True, "ms": 35}
    assert ui.handle({"op": "key_delay", "ms": 80}) == {"ok": True, "ms": 80}
    assert ui._service.delay == 80


def test_toggle_asks_the_window_to_hide_or_show_the_panel():
    ui = _ui()
    sent = []
    ui._send = sent.append
    ui.toggle_panel()
    assert sent == [{"cmd": "toggle"}]


class _ExitedWindow:
    """A Qt window process that has already exited with ``code``."""

    def __init__(self, code: int) -> None:
        self.stdout: list[str] = []
        self.code = code

    def wait(self) -> int:
        return self.code


def _exit_window(ui: KeeperUI, code: int) -> list[str]:
    restarts: list[str] = []
    ui.start = lambda: restarts.append("start") or True  # type: ignore[method-assign]
    ui._proc = _ExitedWindow(code)  # type: ignore[assignment]
    with mock.patch("workshortcuts.keeperui.time.sleep"):
        ui._serve()
    return restarts


def test_a_crashed_window_is_restarted_but_a_window_closed_on_purpose_is_not():
    assert _exit_window(_ui(), 1) == ["start"]
    assert _exit_window(_ui(), 0) == []  # "Hide tray icon"
    stopped = _ui()
    stopped.stop()
    assert _exit_window(stopped, 1) == []  # the daemon is shutting down


def test_hyprland_uses_wayland_so_the_tray_icon_can_register():
    env = {"HYPRLAND_INSTANCE_SIGNATURE": "abc", "WAYLAND_DISPLAY": "wayland-1", "DISPLAY": ":0"}
    with mock.patch("workshortcuts.keeperui.sys.platform", "linux"):
        _qt_platform(env, ":0", "/tmp/xauth")
    assert env["QT_QPA_PLATFORM"] == "wayland"
    assert "XAUTHORITY" not in env
    kde = {"DISPLAY": ":0"}
    with mock.patch("workshortcuts.keeperui.sys.platform", "linux"):
        _qt_platform(kde, ":1", "/tmp/xauth")
    assert kde["QT_QPA_PLATFORM"] == "xcb" and kde["DISPLAY"] == ":1" and kde["XAUTHORITY"] == "/tmp/xauth"


def test_the_start_menu_request_opens_search_once():
    with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": "/run/user/example"}):
        assert keeper_show_request() == Path("/run/user/example/keeper-fill-show")
    path = Path(tempfile.mkdtemp()) / "keeper-fill-show"
    assert take_show_request(path) is False
    path.write_text("", encoding="utf-8")
    assert take_show_request(path) is True
    assert not path.exists()
    assert take_show_request(path) is False


def test_a_window_that_keeps_crashing_is_left_on_the_fallback_panel():
    ui = _ui()
    results = [_exit_window(ui, 3) for _ in range(5)]
    assert results == [["start"], ["start"], ["start"], [], []]
