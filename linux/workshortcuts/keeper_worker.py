"""Long-lived Keeper session for the daemon.

Logging in and syncing a large vault takes about ten seconds, so it is done once here
and every lookup is answered from memory. Requests and replies are one JSON object per
line on stdin and stdout. Secret fields only leave this process for a single record
that the daemon asks for by uid.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from typing import Any

from .keeper_edit import EditError, apply_changes, clean_changes
from .keeper_index import (
    LoginRequired,
    SessionError,
    client_folders,
    credential_runs,
    folder_paths_by_record,
    revision_data,
    rows_from_cache,
    search_rows_from_cache,
)

_UID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _cached_record(params: Any, uid: str) -> dict | None:
    """The record already decrypted in this session. `keeper get` also loads every team and the share list, which stalls a large vault."""
    cache = getattr(params, "record_cache", None) or {}
    rec = cache.get(uid)
    return revision_data(rec, uid) if isinstance(rec, dict) else None


def _index(params: Any) -> dict[str, Any]:
    """Read the catalog from the session already in memory. A vault sync is a separate request, so opening a record is not stuck behind one."""
    cache = getattr(params, "record_cache", None) or {}
    folders = folder_paths_by_record(
        getattr(params, "folder_cache", None) or {},
        getattr(params, "subfolder_record_cache", None) or {},
    )
    return {"fillers": rows_from_cache(cache), "docs": search_rows_from_cache(cache, folders)}


def _history(params: Any, uid: str) -> list[dict]:
    from keepercommander.commands.base import RecordMixin

    return RecordMixin.load_record_history(params, uid) or []


def _edit(params: Any, uid: str, changes: dict[str, str]) -> None:
    """Write the changes to an existing record. Keeper keeps the old values as an earlier version."""
    from keepercommander import record_management, vault
    from keepercommander.sync_down import sync_down

    record = vault.KeeperRecord.load(params, uid)
    if not isinstance(record, (vault.TypedRecord, vault.PasswordRecord)):
        raise EditError("This kind of record cannot be edited here")
    apply_changes(record, changes)
    record_management.update_record(params, record)
    sync_down(params)


def _create(params: Any, changes: dict[str, str], folder_uid: str) -> str:
    """Add a login record inside a client folder and return its uid."""
    from keepercommander import record_management, vault
    from keepercommander.sync_down import sync_down

    record = vault.KeeperRecord.create(params, "login")
    record.type_name = "login"
    apply_changes(record, changes)
    record_management.add_record_to_folder(params, record, folder_uid)
    sync_down(params)
    return record.record_uid


def _sync(params: Any) -> None:
    from keepercommander.sync_down import sync_down

    sync_down(params)  # incremental after the first load


def handle(params: Any, request: dict[str, Any]) -> dict[str, Any]:
    op = request.get("op")
    try:
        if op == "ping":
            return {"ok": True}
        if op == "sync":
            _sync(params)
            return {"ok": True}
        if op == "index":
            return {"ok": True, **_index(params)}
        if op == "get":
            uid = str(request.get("uid") or "")
            if not _UID.fullmatch(uid):
                return {"ok": False, "error": "Refusing to fetch a record with an unexpected id"}
            data = _cached_record(params, uid)
            if data is None:
                return {"ok": False, "error": "That record is not in the vault"}
            return {"ok": True, "json": json.dumps(data)}
        if op in ("history", "revision"):
            uid = str(request.get("uid") or "")
            cache = getattr(params, "record_cache", None) or {}
            if not _UID.fullmatch(uid) or uid not in cache:
                return {"ok": False, "error": "That record is not in the vault"}
            history = _history(params, uid)
            if op == "history":
                return {"ok": True, "revisions": credential_runs(history, uid)}
            index = request.get("index")
            if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(history):
                return {"ok": False, "error": "That revision does not exist"}
            data = revision_data(history[index], uid)
            if data is None:
                return {"ok": False, "error": "That revision could not be read"}
            return {"ok": True, "json": json.dumps(data)}
        if op == "update":
            uid = str(request.get("uid") or "")
            cache = getattr(params, "record_cache", None) or {}
            if not _UID.fullmatch(uid) or uid not in cache:
                return {"ok": False, "error": "That record is not in the vault"}
            _edit(params, uid, clean_changes(request.get("changes")))
            return {"ok": True, "uid": uid}
        if op == "folders":
            return {"ok": True, "folders": client_folders(getattr(params, "folder_cache", None) or {})}
        if op == "add":
            folder = str(request.get("folder") or "")
            if not _UID.fullmatch(folder):
                return {"ok": False, "error": "Choose a client folder"}
            known = {row["uid"] for row in client_folders(getattr(params, "folder_cache", None) or {})}
            if folder not in known:
                return {"ok": False, "error": "That is not a client folder"}
            changes = clean_changes(request.get("changes"), creating=True)
            return {"ok": True, "uid": _create(params, changes, folder)}
    except EditError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        try:
            from keepercommander.error import KeeperApiError
        except ImportError:
            KeeperApiError = ()  # noqa: N806
        if isinstance(exc, KeeperApiError):
            # Keeper answered and said no. The session is fine, so it is not restarted.
            detail = str(getattr(exc, "message", "") or getattr(exc, "result_code", ""))[:120]
            return {"ok": False, "error": f"Keeper did not accept the change ({detail})."}
        # The session may have expired. Ask the daemon to start a fresh worker.
        return {"ok": False, "restart": True, "error": f"Keeper request failed ({type(exc).__name__})."}
    return {"ok": False, "error": "Unknown request"}


def _hide_child_consoles() -> None:
    """Commander runs icacls on its config files. This process has no console, so on Windows
    each of those calls would flash a new console window."""
    if sys.platform != "win32":
        return
    original = subprocess.Popen.__init__

    def init(self: subprocess.Popen, *args: Any, creationflags: int = 0, **kwargs: Any) -> None:
        original(self, *args, creationflags=creationflags | subprocess.CREATE_NO_WINDOW, **kwargs)

    subprocess.Popen.__init__ = init  # type: ignore[method-assign]


def _keep_stdio() -> None:
    """pythonw starts with no console, so stdout and stderr are None and a later print would kill the process."""
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = sys.stderr


def main() -> int:
    _hide_child_consoles()
    _keep_stdio()
    protocol = sys.stdout
    sys.stdout = sys.stderr  # Commander prints progress text; stdout is only for the protocol

    def send(payload: dict[str, Any]) -> None:
        protocol.write(json.dumps(payload, separators=(",", ":")) + "\n")
        protocol.flush()

    try:
        from .keeper_index import open_session

        params = open_session()
    except SessionError as exc:
        send({"ready": False, "error": str(exc), "login_required": isinstance(exc, LoginRequired)})
        return 2
    send({"ready": True})
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except ValueError:
            continue
        if not isinstance(request, dict):
            continue
        reply = handle(params, request)
        reply["id"] = request.get("id")
        send(reply)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
