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
        self.active: VaultRecord | None = None
        self.hits = [SearchHit(uid="Abcdefghij%03d" % number, title="Record %d" % number) for number in range(250)]

    def ui_search(self, term: str):
        if term == "boom":
            raise KeeperError("Keeper is not logged in.")
        return self.hits

    def ui_syncing(self) -> bool:
        return self.syncing

    def ui_active(self):
        return self.active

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


def _keeper_service(**config_ints: int):
    from workshortcuts.keeperservice import KeeperService

    class _Config:
        def get(self, section, key, default=""):
            return default

        def get_int(self, section, key, default=0):
            return config_ints.get(key, default)

    return KeeperService(_Config())


def _active_record() -> VaultRecord:
    return VaultRecord("Abcdefghijklmnopqr1234", "Zoom", "ada", "pw", "https://z.example", "", {}, [])


def test_idle_clear_never_drops_a_loaded_record():
    """A fill window may stay loaded forever, whether visible, covered, or hidden."""
    service = _keeper_service(panel_idle_minutes=5)
    cleared: list[bool] = []
    service.on_forget = lambda: cleared.append(True)
    service._active = _active_record()
    service._touched = 0.0
    service.panel_is_open = lambda: True
    assert service.expire_if_idle(now=10**6) is False
    assert service._active is not None and cleared == []
    service.panel_is_open = lambda: False
    assert service.expire_if_idle(now=10**6) is False
    assert service._active is not None and cleared == []


def test_fill_macro_reuses_a_hidden_active_record_instead_of_searching():
    service = _keeper_service()
    service._active = _active_record()
    searched: list[bool] = []
    filler_calls: list[bool] = []
    service._panel_open = lambda handler: False  # type: ignore[method-assign]
    service._remember_target = lambda handler: None  # type: ignore[method-assign]
    service._search_and_show = lambda handler: searched.append(True)  # type: ignore[method-assign]
    service._fillers = lambda: filler_calls.append(True) or []  # type: ignore[method-assign]
    service.fill_macro(object())
    assert searched == [] and filler_calls == []
    assert service._active is not None and service._active.title == "Zoom"


def test_fill_macro_still_searches_when_no_record_is_active():
    service = _keeper_service()
    service._active = None
    searched: list[bool] = []
    service._panel_open = lambda handler: False  # type: ignore[method-assign]
    service._remember_target = lambda handler: None  # type: ignore[method-assign]
    service._window = lambda handler: object()  # type: ignore[method-assign]
    service._fillers = lambda: []  # type: ignore[method-assign]
    service._search_and_show = lambda handler: searched.append(True)  # type: ignore[method-assign]
    with mock.patch("workshortcuts.keeperservice.match_fillers", return_value=[]):
        service.fill_macro(object())
    assert searched == [True]


def test_active_op_returns_the_daemon_record_for_ui_resync():
    service = FakeService()
    service.active = _active_record()
    ui = KeeperUI(service, object(), None, None)
    reply = ui.handle({"op": "active"})
    assert reply["ok"] is True
    assert reply["record"]["uid"] == "Abcdefghijklmnopqr1234"
    assert reply["record"]["login"] == "ada"
    service.active = None
    assert ui.handle({"op": "active"}) == {"ok": True, "record": None}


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
