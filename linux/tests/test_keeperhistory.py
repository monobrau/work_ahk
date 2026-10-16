import json
from types import SimpleNamespace

from workshortcuts import keeper_worker
from workshortcuts.keeper_index import credential_runs, revision_data
from workshortcuts.keeperfill import VaultRecord
from workshortcuts.keeperservice import KeeperService
from workshortcuts.keeperui import KeeperUI
from workshortcuts.keepervault import KeeperError, KeeperVault

UID = "Abcdefghijklmnopqr1234"


def _rev(login: str, password: str, when_s: int, title: str = "Zoom", user: str = "chris", totp: str = "") -> dict:
    fields = [{"type": "login", "value": [login]}, {"type": "password", "value": [password]}]
    if totp:
        fields.append({"type": "oneTimeCode", "value": [totp]})
    data = {"title": title, "type": "login", "fields": fields, "custom": [], "notes": ""}
    return {
        "data_unencrypted": json.dumps(data).encode(),
        "client_modified_time": when_s * 1000,
        "user_name": user,
    }


# Newest first, like Commander. The middle revision only edited the title.
HISTORY = [
    _rev("ada", "new-pass", 3000),
    _rev("ada", "old-pass", 2000, title="Zoom (renamed)"),
    _rev("ada", "old-pass", 1000),
    _rev("bob", "first-pass", 500),
]


def test_runs_fold_title_only_edits_and_say_what_changed_without_secrets():
    runs = credential_runs(HISTORY, UID)
    assert [run["version"] for run in runs] == ["Current", "V.2", "V.1"]
    assert [run["index"] for run in runs] == [0, 2, 3]  # each set is named by where it was first saved
    assert runs[0]["changed"] == ["password"]
    assert runs[1]["changed"] == ["login", "password"]
    assert runs[2]["changed"] == []
    assert runs[1]["time"] == 1000  # when this password was first saved
    assert "new-pass" not in json.dumps(runs) and "old-pass" not in json.dumps(runs)


def test_unreadable_revisions_are_skipped_but_indexes_stay_true():
    broken = {"client_modified_time": 1, "user_name": "x"}
    runs = credential_runs([HISTORY[0], broken, HISTORY[3]], UID)
    assert [run["index"] for run in runs] == [0, 2]


def test_legacy_revisions_are_mapped_to_login_and_password():
    legacy = {
        "data_unencrypted": json.dumps(
            {"title": "Old", "secret1": "ann", "secret2": "pw-legacy", "link": "https://x", "notes": "n"}
        ).encode()
    }
    data = revision_data(legacy, UID)
    assert data["record_uid"] == UID and data["login"] == "ann" and data["password"] == "pw-legacy"


def test_legacy_extra_totp_reaches_the_record():
    from workshortcuts.keeperfill import parse_record

    legacy = {
        "data_unencrypted": json.dumps({"title": "Old", "secret1": "ann", "secret2": "pw-legacy"}).encode(),
        "extra_unencrypted": json.dumps(
            {"fields": [{"field_type": "totp", "data": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}]}
        ).encode(),
    }
    record = parse_record(revision_data(legacy, UID))
    assert record.totp == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert record.current_totp(now=59) == "287082"


def test_worker_history_and_revision_ops():
    original = keeper_worker._history
    keeper_worker._history = lambda params, uid: HISTORY
    try:
        params = SimpleNamespace(record_cache={UID: {}})
        listing = keeper_worker.handle(params, {"op": "history", "uid": UID})
        assert listing["ok"] and len(listing["revisions"]) == 3
        picked = keeper_worker.handle(params, {"op": "revision", "uid": UID, "index": 3})
        assert json.loads(picked["json"])["fields"][0]["value"] == ["bob"]
        assert keeper_worker.handle(params, {"op": "revision", "uid": UID, "index": 9})["ok"] is False
        assert keeper_worker.handle(params, {"op": "revision", "uid": UID, "index": True})["ok"] is False
        assert keeper_worker.handle(params, {"op": "history", "uid": "not-in-vault-xx"})["ok"] is False
        assert keeper_worker.handle(params, {"op": "history", "uid": "../etc"})["ok"] is False
    finally:
        keeper_worker._history = original


class _StubWorker:
    def request(self, op, timeout=60, **args):
        if op == "history":
            return {"ok": True, "revisions": credential_runs(HISTORY, args["uid"])}
        data = revision_data(HISTORY[args["index"]], args["uid"])
        return {"ok": True, "json": json.dumps(data)}


def test_vault_parses_history_and_revisions():
    vault = KeeperVault("keeper", worker=_StubWorker())
    assert len(vault.history(UID)) == 3
    record = vault.get_revision(UID, 3)
    assert (record.login, record.password) == ("bob", "first-pass")
    try:
        vault.history("bad id")
    except KeeperError:
        pass
    else:
        raise AssertionError("expected KeeperError")
    try:
        KeeperVault("keeper").history(UID)
    except KeeperError as exc:
        assert "Keeper session" in str(exc)
    else:
        raise AssertionError("expected KeeperError")


class _Config:
    def get(self, section, key, default=""):
        return default

    def get_int(self, section, key, default=0):
        return default


def _service() -> KeeperService:
    service = KeeperService(_Config())
    service._vault = lambda: KeeperVault("keeper", worker=_StubWorker())
    service._active = VaultRecord(UID, "Zoom", "ada", "new-pass", "https://z.example", "", {}, [], notes="keep me")
    return service


def test_switching_keeps_title_and_notes_and_changes_only_the_credentials():
    service = _service()
    record = service.ui_use_revision(3)
    assert (record.login, record.password) == ("bob", "first-pass")
    assert record.title == "Zoom" and record.notes == "keep me" and record.url == "https://z.example"
    assert service._active is record  # fill hotkeys type what the window shows
    assert service.ui_use_revision(0).password == "new-pass"


def test_history_needs_an_open_record():
    service = KeeperService(_Config())
    for call in (service.ui_history, lambda: service.ui_use_revision(0)):
        try:
            call()
        except KeeperError:
            pass
        else:
            raise AssertionError("expected KeeperError")


def test_window_protocol_for_history():
    service = _service()
    ui = KeeperUI(service, object(), None, None)
    listing = ui.handle({"op": "history"})
    assert listing["ok"] and listing["revisions"][0]["version"] == "Current"
    reply = ui.handle({"op": "revision", "index": 3})
    assert reply["record"]["login"] == "bob" and reply["record"]["title"] == "Zoom"
    assert ui.handle({"op": "revision", "index": -1})["ok"] is False
    assert ui.handle({"op": "revision", "index": "1"})["ok"] is False
