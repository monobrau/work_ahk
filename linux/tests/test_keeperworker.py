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
