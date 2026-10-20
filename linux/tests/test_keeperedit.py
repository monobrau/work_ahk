from unittest import mock

from workshortcuts import keeper_worker, keeperservice
from workshortcuts.keeper_edit import EditError, apply_changes, clean_changes
from workshortcuts.keeperfill import VaultRecord
from workshortcuts.keeperservice import KeeperService
from workshortcuts.keeperui import KeeperUI
from workshortcuts.keepervault import KeeperError, KeeperVault

SECRET = "JBSWY3DPEHPK3PXP"
UID = "Abcdefghijklmnopqr1234"


def _error(raw, **kwargs):
    try:
        clean_changes(raw, **kwargs)
    except EditError as exc:
        return str(exc)
    raise AssertionError("expected EditError")


def test_changes_are_trimmed_where_that_is_safe_and_passwords_are_left_alone():
    changes = clean_changes({"title": "  Zoom  ", "login": " ada ", "password": " p w ", "notes": "a\nb"})
    assert changes == {"title": "Zoom", "login": "ada", "password": " p w ", "notes": "a\nb"}


def test_two_factor_secret_may_be_empty_a_base32_secret_or_an_otpauth_link():
    assert clean_changes({"totp": ""}) == {"totp": ""}
    assert clean_changes({"totp": "jbsw y3dp-ehpk 3pxp"}) == {"totp": SECRET}
    link = f"otpauth://totp/Zoom?secret={SECRET}&digits=6"
    assert clean_changes({"totp": link}) == {"totp": link}
    assert "valid two-factor" in _error({"totp": "not a secret!"})
    assert "valid two-factor" in _error({"totp": "otpauth://totp/x?issuer=y"})


def test_bad_edits_are_refused_with_a_reason():
    assert "No changes" in _error("nope")
    assert "Nothing was changed" in _error({})
    assert "Unknown field" in _error({"url": "https://example.com"})
    assert "must be text" in _error({"login": 5})
    assert "too long" in _error({"title": "x" * 301})
    assert "one line" in _error({"password": "a\nb"})
    assert "title cannot be empty" in _error({"title": "   "})
    assert "needs a title" in _error({"login": "ada"}, creating=True)
    assert clean_changes({"title": "New"}, creating=True) == {"title": "New"}


class _Field:
    def __init__(self, type_name, value):
        self.type = type_name
        self.value = list(value)


class _Typed:
    def __init__(self, *fields):
        self.title = "Zoom"
        self.notes = "old notes"
        self.fields = list(fields)

    def get_typed_field(self, type_name):
        return next((f for f in self.fields if f.type == type_name), None)


def _new_field(type_name, value):
    return _Field(type_name, [value])


def test_typed_record_edits_change_only_what_was_sent():
    record = _Typed(_Field("login", ["ada"]), _Field("password", ["old"]), _Field("url", ["https://z.example"]))
    apply_changes(record, {"password": "new", "notes": "n"}, _new_field)
    assert record.get_typed_field("password").value == ["new"]
    assert record.get_typed_field("login").value == ["ada"]
    assert record.get_typed_field("url").value == ["https://z.example"]
    assert record.title == "Zoom" and record.notes == "n"


def test_typed_record_gets_a_field_it_did_not_have_and_clearing_empties_it():
    record = _Typed(_Field("login", ["ada"]))
    apply_changes(record, {"password": "pw", "totp": SECRET, "title": "Zoom work"}, _new_field)
    assert record.get_typed_field("password").value == ["pw"]
    assert record.get_typed_field("oneTimeCode").value == [f"otpauth://totp/Zoom%20work?secret={SECRET}"]
    apply_changes(record, {"login": "", "totp": ""}, _new_field)
    assert record.get_typed_field("login").value == []
    assert record.get_typed_field("oneTimeCode").value == []
    before = len(record.fields)
    apply_changes(_Typed(), {"password": ""}, _new_field)  # clearing something that is not there adds nothing
    assert len(record.fields) == before


def test_otpauth_links_are_stored_as_typed():
    record = _Typed()
    link = f"otpauth://totp/Mine?secret={SECRET}&period=60"
    apply_changes(record, {"totp": link}, _new_field)
    assert record.get_typed_field("oneTimeCode").value == [link]


class _Legacy:
    title = "Old"
    notes = ""
    login = "ada"
    password = "pw"
    totp = ""


def test_legacy_records_are_edited_through_their_attributes():
    record = _Legacy()
    apply_changes(record, {"login": "bob", "totp": SECRET, "title": "T"})
    assert (record.login, record.password, record.title) == ("bob", "pw", "T")
    assert record.totp == f"otpauth://totp/T?secret={SECRET}"


# --- the worker ---------------------------------------------------------------------------

class _Folder:
    def __init__(self, uid, name, kind="shared_folder", parent=None):
        self.uid = uid
        self.name = name
        self.type = kind
        self.parent_uid = parent


FOLDER = "ClientFolderUid00000001"


class _Params:
    record_cache = {UID: {}}
    folder_cache = {FOLDER: _Folder(FOLDER, "Contoso")}


def test_client_folders_are_the_top_level_company_folders():
    from workshortcuts.keeper_index import client_folders

    root = _Folder("", "My Vault", kind="/")
    company = _Folder(FOLDER, "Contoso")
    nested = _Folder("NestedFolderUid0000001", "Servers", parent=FOLDER)
    personal = _Folder("PersonalFolderUid00001", "Notes", kind="user_folder")
    rows = client_folders({
        "": root,
        FOLDER: company,
        nested.uid: nested,
        personal.uid: personal,
    })
    assert rows == [
        {"uid": FOLDER, "name": "Contoso"},
        {"uid": personal.uid, "name": "Notes"},
    ]


def test_worker_saves_checked_changes_and_does_not_restart_on_a_refusal():
    with mock.patch.object(keeper_worker, "_edit") as edit:
        reply = keeper_worker.handle(_Params(), {"op": "update", "uid": UID, "changes": {"login": " bob "}})
    assert reply == {"ok": True, "uid": UID}
    assert edit.call_args.args[1:] == (UID, {"login": "bob"})

    reply = keeper_worker.handle(_Params(), {"op": "update", "uid": UID, "changes": {"totp": "nonsense!"}})
    assert reply["ok"] is False and "restart" not in reply and "valid two-factor" in reply["error"]

    reply = keeper_worker.handle(_Params(), {"op": "update", "uid": "Zzzzzzzzzzzzzzzzzzzzzz", "changes": {"login": "x"}})
    assert reply["ok"] is False and "not in the vault" in reply["error"]


def test_worker_adds_a_record_only_into_a_client_folder_and_only_with_a_title():
    with mock.patch.object(keeper_worker, "_create", return_value=UID) as create:
        reply = keeper_worker.handle(
            _Params(), {"op": "add", "changes": {"title": "New", "login": "ada"}, "folder": FOLDER}
        )
        assert reply == {"ok": True, "uid": UID}
        assert create.call_args.args[1:] == ({"title": "New", "login": "ada"}, FOLDER)
        reply = keeper_worker.handle(_Params(), {"op": "add", "changes": {"title": "New"}})
        assert reply["ok"] is False and "client folder" in reply["error"] and create.call_count == 1
        reply = keeper_worker.handle(_Params(), {"op": "add", "changes": {"login": "ada"}, "folder": FOLDER})
    assert reply["ok"] is False and "needs a title" in reply["error"]


def test_create_places_the_record_in_the_given_folder():
    class _Record:
        def __init__(self):
            self.record_uid = UID
            self.title = ""
            self.notes = ""
            self.fields = []

    record = _Record()
    with mock.patch("keepercommander.vault.KeeperRecord.create", return_value=record), \
            mock.patch("keepercommander.record_management.add_record_to_folder") as add, \
            mock.patch("keepercommander.sync_down.sync_down"):
        assert keeper_worker._create(object(), {"title": "New"}, FOLDER) == UID
    assert add.call_args.args[2] == FOLDER


def test_worker_reports_a_keeper_refusal_without_restarting_but_restarts_on_other_failures():
    from keepercommander.error import KeeperApiError

    with mock.patch.object(keeper_worker, "_edit", side_effect=KeeperApiError("record_read_only", "No permission")):
        reply = keeper_worker.handle(_Params(), {"op": "update", "uid": UID, "changes": {"login": "x"}})
    assert reply["ok"] is False and "restart" not in reply and "No permission" in reply["error"]

    with mock.patch.object(keeper_worker, "_edit", side_effect=RuntimeError("session gone")):
        reply = keeper_worker.handle(_Params(), {"op": "update", "uid": UID, "changes": {"login": "x"}})
    assert reply["restart"] is True and "session gone" not in reply["error"]


# --- the daemon side ----------------------------------------------------------------------

class _Worker:
    def __init__(self):
        self.requests = []

    def request(self, op, timeout=60, **args):
        self.requests.append((op, args))
        return {"ok": True, "uid": UID}


def test_vault_checks_edits_before_asking_the_worker():
    worker = _Worker()
    vault = KeeperVault("keeper", worker=worker)
    vault.update_record(UID, {"login": " bob "})
    assert worker.requests == [("update", {"uid": UID, "changes": {"login": "bob"}})]
    try:
        vault.update_record(UID, {"totp": "nonsense!"})
        assert False, "expected KeeperError"
    except KeeperError as exc:
        assert "valid two-factor" in str(exc)
    try:
        vault.update_record("../etc", {"login": "x"})
        assert False, "expected KeeperError"
    except KeeperError:
        pass
    assert len(worker.requests) == 1
    assert vault.add_record({"title": "New"}, FOLDER) == UID
    assert worker.requests[-1] == ("add", {"changes": {"title": "New"}, "folder": FOLDER})


class _Config:
    def get(self, section, key, default=""):
        return default

    def get_int(self, section, key, default=0):
        return default


def _record(login="ada", totp=""):
    return VaultRecord(UID, "Zoom", login, "pw", "", totp, {}, [], notes="n")


def _service(saved_login="bob"):
    service = KeeperService(_Config())
    vault = mock.Mock()
    vault.get_record.side_effect = lambda uid: _record(saved_login)
    vault.add_record.return_value = UID
    service._vault = lambda: vault
    service._index_at = 123.0
    return service, vault


def _quiet(service, fn):
    with mock.patch.object(keeperservice.threading.Thread, "start", lambda t: None), \
            mock.patch.object(service, "refresh_index", lambda: None):
        return fn()


def test_saving_updates_the_vault_reloads_the_record_and_refreshes_search():
    service, vault = _service()
    service._active = _record()
    record = _quiet(service, lambda: service.ui_save(UID, {"login": "bob"}))
    vault.update_record.assert_called_once_with(UID, {"login": "bob"})
    assert record.login == "bob" and service._active is record
    assert service._index_at == 0.0


def test_saving_needs_that_record_to_be_the_open_one():
    service, vault = _service()
    for active in (None, VaultRecord("Other0000000000000000", "T", "", "", "", "", {}, [])):
        service._active = active
        try:
            service.ui_save(UID, {"login": "bob"})
            assert False, "expected KeeperError"
        except KeeperError as exc:
            assert "Open the record again" in str(exc)
    vault.update_record.assert_not_called()


def test_adding_opens_the_new_record_and_refreshes_search():
    service, vault = _service()
    record = _quiet(service, lambda: service.ui_add({"title": "New"}, FOLDER))
    vault.add_record.assert_called_once_with({"title": "New"}, FOLDER)
    assert service._active is record and service._index_at == 0.0


def test_the_two_factor_secret_is_only_given_for_the_open_record():
    service, _ = _service()
    service._active = _record(totp=SECRET)
    assert service.ui_totp_secret(UID) == SECRET
    try:
        service.ui_totp_secret("Other0000000000000000")
        assert False, "expected KeeperError"
    except KeeperError:
        pass


class _UiService:
    def __init__(self):
        self.calls = []

    def ui_totp_secret(self, uid):
        self.calls.append(("edit", uid))
        return SECRET

    def ui_save(self, uid, changes):
        self.calls.append(("save", uid, changes))
        return _record(changes.get("login", "ada"))

    def ui_add(self, changes, folder):
        self.calls.append(("new", changes, folder))
        if changes.get("title") == "boom":
            raise KeeperError("Keeper did not accept the change (No permission).")
        return _record()

    def ui_touch(self):
        self.calls.append(("touch",))


def test_window_requests_for_editing_reach_the_service_and_errors_come_back_as_text():
    service = _UiService()
    ui = KeeperUI(service, object(), None, None)
    assert ui.handle({"op": "edit", "uid": UID}) == {"ok": True, "totp": SECRET}
    reply = ui.handle({"op": "save", "uid": UID, "changes": {"login": "bob"}})
    assert reply["ok"] and reply["record"]["login"] == "bob" and "totp" not in reply["record"]
    assert ui.handle({"op": "new", "changes": {"title": "T"}})["ok"]
    assert ui.handle({"op": "new", "changes": {"title": "boom"}}) == {
        "ok": False, "error": "Keeper did not accept the change (No permission).",
    }
    assert ui.handle({"op": "save", "uid": UID, "changes": "x"})["ok"] is False
    assert ui.handle({"op": "touch"}) == {"ok": True}
    assert ("save", UID, {"login": "bob"}) in service.calls
