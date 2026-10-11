from workshortcuts.keeperfill import VaultRecord
from workshortcuts.keeperui import KeeperUI, record_view
from workshortcuts.keepervault import KeeperError, SearchHit


class FakeService:
    def __init__(self) -> None:
        self.filled: list[str] = []
        self.hits = [SearchHit(uid="Abcdefghij%03d" % number, title="Record %d" % number) for number in range(250)]

    def ui_search(self, term: str):
        if term == "boom":
            raise KeeperError("Keeper is not logged in.")
        return self.hits

    def ui_open(self, uid: str):
        return VaultRecord(uid, "Zoom", "ada", "hunter2-test", "https://z.example", "", {}, [], notes="note")

    def ui_totp(self) -> str:
        return "123456"

    def ui_fill(self, handler, which: str) -> None:
        self.filled.append(which)


def _ui() -> KeeperUI:
    return KeeperUI(FakeService(), object(), None, None)


def test_search_is_capped_and_flags_truncation():
    reply = _ui().handle({"op": "search", "term": "rec"})
    assert reply["ok"] and len(reply["hits"]) == 200 and reply["truncated"]


def test_login_errors_reach_the_window_as_text():
    reply = _ui().handle({"op": "search", "term": "boom"})
    assert reply == {"ok": False, "error": "Keeper is not logged in."}


def test_open_returns_the_record_for_the_panel_and_repr_stays_hidden():
    reply = _ui().handle({"op": "open", "uid": "Abcdefghij001"})
    assert reply["record"]["login"] == "ada" and reply["record"]["notes"] == "note"
    assert reply["record"]["has_totp"] is False
    assert "hunter2-test" not in repr(VaultRecord("u", "t", "ada", "hunter2-test", "", "", {}, []))


def test_fill_only_accepts_known_kinds_and_panel_state_is_tracked():
    ui = _ui()
    assert ui.handle({"op": "fill", "which": "password"}) == {"ok": True}
    assert ui.handle({"op": "fill", "which": "rm -rf"})["ok"] is False
    assert ui._service.filled == ["password"]
    ui.handle({"op": "panel", "visible": True})
    assert ui.panel_open
    assert ui.handle({"op": "totp"})["code"] == "123456"
    assert record_view(VaultRecord("u", "t", "", "", "", "JBSWY3DP", {}, []))["has_totp"] is True


def test_toggle_asks_the_window_to_hide_or_show_the_panel():
    ui = _ui()
    sent = []
    ui._send = sent.append
    ui.toggle_panel()
    assert sent == [{"cmd": "toggle"}]
