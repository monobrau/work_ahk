import json
import sys
import time

from workshortcuts.keeperworker import KeeperWorker
from workshortcuts.keepervault import KeeperError, KeeperVault

# A stand-in for keeper_worker: prints ready, then answers requests from a canned record.
_STUB = r"""
import json, sys
print(json.dumps({"ready": True}), flush=True)
record = {"record_uid": "Abcdefghijklmnopqr1234", "title": "Zoom",
          "fields": [{"type": "login", "value": ["ada"]}, {"type": "password", "value": ["hunter2-test"]}]}
for line in sys.stdin:
    req = json.loads(line)
    if req["op"] == "get":
        reply = {"ok": True, "json": json.dumps(record)}
    elif req["op"] == "index":
        reply = {"ok": True, "fillers": [], "docs": [{"uid": "Abcdefghijklmnopqr1234", "title": "Zoom", "text": "Zoom ada"}]}
    elif req["op"] == "boom":
        reply = {"ok": False, "restart": True, "error": "Keeper request failed (RuntimeError)."}
    else:
        reply = {"ok": False, "error": "Unknown request"}
    reply["id"] = req["id"]
    print(json.dumps(reply), flush=True)
"""

_NOT_LOGGED_IN = r"""
import json
print(json.dumps({"ready": False, "error": "Keeper is not logged in. Run `keeper login` in a terminal, then try again."}), flush=True)
"""


def _worker(script: str) -> KeeperWorker:
    return KeeperWorker([sys.executable, "-c", script])


def test_lookups_reuse_one_session_and_are_fast():
    worker = _worker(_STUB)
    vault = KeeperVault("keeper", worker=worker)
    try:
        first = vault.get_record("Abcdefghijklmnopqr1234")
        pid = worker._proc.pid
        started = time.monotonic()
        second = vault.get_record("Abcdefghijklmnopqr1234")
        elapsed = time.monotonic() - started
        assert first.password == second.password == "hunter2-test"
        assert worker._proc.pid == pid
        assert elapsed < 1.0
        fillers, docs = vault.index_catalog()
        assert fillers == [] and docs[0].title == "Zoom"
    finally:
        worker.stop()


def test_login_failure_is_reported_without_a_traceback():
    worker = _worker(_NOT_LOGGED_IN)
    try:
        worker.request("get", uid="Abcdefghijklmnopqr1234")
    except KeeperError as exc:
        assert "keeper login" in str(exc)
    else:
        raise AssertionError("expected KeeperError")


def test_failed_request_restarts_the_session_next_time():
    worker = _worker(_STUB)
    try:
        worker.request("get", uid="Abcdefghijklmnopqr1234")
        first = worker._proc.pid
        try:
            worker.request("boom")
        except KeeperError as exc:
            assert "RuntimeError" in str(exc)
        else:
            raise AssertionError("expected KeeperError")
        worker.request("get", uid="Abcdefghijklmnopqr1234")
        assert worker._proc.pid != first
    finally:
        worker.stop()


def test_worker_rejects_odd_ids_before_running_anything():
    from workshortcuts.keeper_worker import handle

    assert handle(object(), {"op": "get", "uid": "../etc/passwd"})["ok"] is False


def test_opening_a_record_reads_the_cache_including_an_id_that_starts_with_a_dash():
    import types

    from workshortcuts.keeper_worker import handle

    uid = "-AbCdEfGhIjKlMnOpQrStUv"
    params = types.SimpleNamespace(
        record_cache={
            uid: {
                "data_unencrypted": json.dumps(
                    {"title": "Zoom", "fields": [{"type": "login", "value": ["ada"]}, {"type": "password", "value": ["pw"]}]}
                )
            }
        }
    )
    reply = handle(params, {"op": "get", "uid": uid})
    assert reply["ok"] is True
    data = json.loads(reply["json"])
    assert data["record_uid"] == uid and data["title"] == "Zoom"
    assert handle(params, {"op": "get", "uid": "Abcdefghijklmnopqr1234"})["ok"] is False


def test_expired_login_fails_fast_without_printing_the_sso_link():
    import contextlib
    import io
    import types

    from workshortcuts.keeper_index import SessionError, open_session

    link = "https://keeper.example/sso/login?payload=SECRETISH"

    def login(params):  # what Commander does with no saved session
        print(link)
        input("Selection: ")

    package = types.ModuleType("keepercommander")
    package.api = types.SimpleNamespace(login=login)
    main = types.ModuleType("keepercommander.__main__")
    main.get_params_from_config = lambda: types.SimpleNamespace(user="a@example.com", config={}, session_token=None)
    sync = types.ModuleType("keepercommander.sync_down")
    sync.sync_down = lambda params: None
    fakes = {"keepercommander": package, "keepercommander.__main__": main, "keepercommander.sync_down": sync}
    saved = {name: sys.modules.get(name) for name in fakes}
    sys.modules.update(fakes)
    real_stdin = sys.stdin
    sys.stdin = io.StringIO("this must never be read\n")  # stands in for the worker's request pipe
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                open_session()
            except SessionError as exc:
                assert "keeper login" in str(exc)
            else:
                raise AssertionError("expected SessionError")
        assert sys.stdin.read() == "this must never be read\n"  # the pipe was restored untouched
    finally:
        sys.stdin = real_stdin
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
    assert link not in out.getvalue() + err.getvalue()


def test_a_saved_session_that_keeper_sends_back_to_sso_asks_the_user_to_sign_in():
    import types
    from unittest import mock

    from workshortcuts.keeper_index import LoginRequired, open_session

    def login(params):  # Commander when persistent login is refused and it cannot prompt
        raise KeyboardInterrupt()

    package = types.ModuleType("keepercommander")
    package.api = types.SimpleNamespace(login=login)
    main = types.ModuleType("keepercommander.__main__")
    main.get_params_from_config = lambda: types.SimpleNamespace(user="a@example.com", config={}, session_token=None)
    sync = types.ModuleType("keepercommander.sync_down")
    sync.sync_down = lambda params: None
    fakes = {"keepercommander": package, "keepercommander.__main__": main, "keepercommander.sync_down": sync}
    with mock.patch.dict(sys.modules, fakes):
        try:
            open_session()
        except LoginRequired:
            pass
        else:
            raise AssertionError("expected LoginRequired")


def _session_with(login, clone_code="SECRET-CLONE-CODE", session_token=None):
    """Run open_session against a fake Commander; returns (result or exception, what went to stderr)."""
    import contextlib
    import io
    import types
    from unittest import mock

    from workshortcuts.keeper_index import open_session

    params = types.SimpleNamespace(user="a@example.com", config={}, session_token=session_token, clone_code=clone_code, record_cache={"u": {}})
    package = types.ModuleType("keepercommander")
    package.api = types.SimpleNamespace(login=lambda p: login(p))
    main = types.ModuleType("keepercommander.__main__")
    main.get_params_from_config = lambda: params
    sync = types.ModuleType("keepercommander.sync_down")
    sync.sync_down = lambda p: None
    fakes = {"keepercommander": package, "keepercommander.__main__": main, "keepercommander.sync_down": sync}
    err = io.StringIO()
    with mock.patch.dict(sys.modules, fakes), contextlib.redirect_stderr(err):
        try:
            result = open_session()
        except Exception as exc:  # the caller inspects it
            result = exc
    return result, err.getvalue()


def test_a_rejected_saved_login_is_logged_with_its_reason_but_no_link_or_secret():
    def login(params):
        print("Keeper wants you to sign in again")
        input("Open https://keeper.example/sso/login?payload=SECRETISH and paste the token: ")

    result, note = _session_with(login)
    assert type(result).__name__ == "LoginRequired"
    assert "keeper session: saved login" in note and "was not accepted (EOFError)" in note
    assert "<link>" in note and "SECRETISH" not in note and "keeper.example" not in note
    assert "SECRET-CLONE-CODE" not in note


def test_a_session_note_is_skipped_when_pythonw_has_no_console():
    from workshortcuts.keeper_index import _note

    stdout, stderr = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = None
    try:
        _note("saved login abc was not accepted (EOFError)")
    finally:
        sys.stdout, sys.stderr = stdout, stderr


def test_the_catalog_is_read_from_memory_and_only_a_sync_request_contacts_keeper():
    import types
    from unittest import mock

    from workshortcuts.keeper_worker import handle

    calls = []
    package = types.ModuleType("keepercommander")
    sync = types.ModuleType("keepercommander.sync_down")
    sync.sync_down = lambda params: calls.append(params)
    params = types.SimpleNamespace(record_cache={}, folder_cache={}, subfolder_record_cache={})
    fakes = {"keepercommander": package, "keepercommander.sync_down": sync}
    with mock.patch.dict(sys.modules, fakes):
        catalog = handle(params, {"op": "index"})
        assert catalog["ok"] is True and catalog["docs"] == [] and calls == []
        assert handle(params, {"op": "sync"}) == {"ok": True}
    assert calls == [params]


def test_the_worker_gets_a_stderr_when_pythonw_has_none():
    from workshortcuts.keeper_worker import _keep_stdio

    stdout, stderr = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = None
    try:
        _keep_stdio()
        assert sys.stderr is not None and sys.stdout is not None
    finally:
        for stream in (sys.stdout, sys.stderr):
            if stream is not None and stream is not stdout and stream is not stderr:
                stream.close()
        sys.stdout, sys.stderr = stdout, stderr


def test_a_successful_login_logs_the_saved_login_before_and_after():
    def login(params):
        params.session_token = "token"
        params.clone_code = "NEW-CLONE-CODE"

    result, note = _session_with(login)
    assert result is not None and not isinstance(result, Exception)
    before = _fingerprint("SECRET-CLONE-CODE")
    after = _fingerprint("NEW-CLONE-CODE")
    assert f"logged in with saved login {before}; the saved login is now {after}" in note
    assert before != after and "CLONE-CODE" not in note


def _fingerprint(value):
    from workshortcuts.keeper_index import _fingerprint as fingerprint

    return fingerprint(value)
