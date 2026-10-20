"""Talk to the Keeper Commander CLI. Record JSON is parsed in memory and never logged."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .keeper_edit import EditError, clean_changes
from .keeperfill import FillerEntry, SearchDoc, VaultRecord, entry_from_row, parse_record

_UID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_LOGIN_MSG = "Keeper is not logged in. Run `keeper login` in a terminal, then try again."


class KeeperError(RuntimeError):
    pass


class KeeperLoginRequired(KeeperError):
    """Keeper has no usable session; signing in again fixes it."""


@dataclass(frozen=True)
class SearchHit:
    uid: str
    title: str
    folder: str = ""
    login: str = ""


def resolve_keeper_cli(configured: str) -> str:
    name = (configured or "keeper").strip() or "keeper"
    if os.path.isabs(name) or "/" in name or "\\" in name:
        return name
    found = shutil.which(name)
    if found:
        return found
    local = Path.home() / ".local" / "bin" / name
    if local.is_file():
        return str(local)
    for candidate in _windows_keeper_scripts(name):
        if candidate.is_file():
            return str(candidate)
    return name


def _windows_keeper_scripts(name: str):
    """pip --user and the py launcher put keeper.exe outside PATH on Windows."""
    if os.name != "nt":
        return
    import sys

    names = (f"{name}.exe", f"{name}.cmd", name)
    roots = [
        Path(sys.executable).resolve().parent / "Scripts",
        Path(os.environ.get("APPDATA", "")) / "Python" / f"Python{sys.version_info.major}{sys.version_info.minor}" / "Scripts",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Python" / f"Python{sys.version_info.major}{sys.version_info.minor}" / "Scripts",
    ]
    for root in roots:
        for filename in names:
            yield root / filename


def parse_search_output(text: str) -> list[SearchHit]:
    payload = _extract_json(text)
    if not isinstance(payload, list):
        raise KeeperError("Keeper search returned unexpected data")
    hits: list[SearchHit] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        if row.get("type") not in (None, "record"):
            continue
        uid = str(row.get("uid") or row.get("record_uid") or "")
        title = str(row.get("name") or row.get("title") or uid)
        if _UID.fullmatch(uid):
            hits.append(SearchHit(uid=uid, title=title))
    return hits


def parse_get_output(text: str) -> VaultRecord:
    payload = _extract_json(text)
    if not isinstance(payload, dict):
        raise KeeperError("Keeper record was not a JSON object")
    record = parse_record(payload)
    if not record.uid:
        raise KeeperError("Keeper record had no uid")
    return record


def _extract_json(text: str) -> object:
    start = None
    for index, char in enumerate(text):
        if char in "[{":
            start = index
            break
    if start is None:
        raise KeeperError("Keeper returned no JSON")
    try:
        return json.loads(text[start:])
    except json.JSONDecodeError as exc:
        raise KeeperError("Keeper returned unreadable JSON") from exc


def _login_required(text: str) -> bool:
    lowered = (text or "").lower()
    return (
        "eof when reading a line" in lowered
        or "sso login" in lowered
        or "not logged in" in lowered
        or "paste sso token" in lowered
        or "login --server" in lowered
    )


def _safe_error(stderr: str) -> str:
    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    text = lines[-1] if lines else "Keeper command failed"
    if len(text) > 240:
        text = text[:240]
    return text


def _filler_entries(rows: object) -> list[FillerEntry]:
    entries: list[FillerEntry] = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and _UID.fullmatch(str(row.get("uid") or "")):
            entries.append(entry_from_row(row))
    return entries


def _search_docs(rows: object) -> list[SearchDoc]:
    docs: list[SearchDoc] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        uid = str(row.get("uid") or "")
        if not _UID.fullmatch(uid):
            continue
        docs.append(
            SearchDoc(
                uid=uid,
                title=str(row.get("title") or ""),
                text=str(row.get("text") or ""),
                folder=str(row.get("folder") or ""),
                login=str(row.get("login") or ""),
            )
        )
    return docs


def _checked_changes(changes: object, creating: bool = False) -> dict:
    try:
        return clean_changes(changes, creating=creating)
    except EditError as exc:
        raise KeeperError(str(exc)) from exc


def _checked(proc: subprocess.CompletedProcess[str], parser):
    blob = f"{proc.stderr or ''}\n{proc.stdout or ''}"
    if "persistent login is not working" in blob.lower():
        # The CLI cannot use the saved session on its own. It is the fallback while the
        # daemon's session is still connecting (about a minute after a start), so it is not a sign-out.
        raise KeeperError("Keeper is not ready yet. Wait a minute and try again.")
    if _login_required(blob):
        raise KeeperLoginRequired(_LOGIN_MSG)
    if proc.returncode != 0:
        raise KeeperError(_safe_error(proc.stderr))
    return parser(proc.stdout)


class KeeperVault:
    def __init__(self, cli: str, worker: object | None = None) -> None:
        self.cli = resolve_keeper_cli(cli)
        self._worker = worker  # a KeeperWorker; without one, the slow CLI is used

    def search(self, term: str) -> list[SearchHit]:
        cleaned = " ".join(term.split())
        if not cleaned:
            return []
        if len(cleaned) > 200:
            raise KeeperError("Search text is too long")
        proc = self._run(
            ["--batch-mode", "search", "--categories=r", "--format=json", cleaned],
            timeout=45,
        )
        return _checked(proc, parse_search_output)

    def get_record(self, uid: str) -> VaultRecord:
        if not _UID.fullmatch(uid):
            raise KeeperError("Refusing to fetch a record with an unexpected id")
        if self._worker is not None:
            reply = self._worker.request("get", timeout=60, uid=uid)
            return parse_get_output(str(reply.get("json") or ""))
        proc = self._run(
            ["--batch-mode", "get", "--format=json", uid],
            timeout=45,
        )
        return _checked(proc, parse_get_output)

    def history(self, uid: str) -> list[dict]:
        """Distinct credential sets for a record, newest first. Never carries secret values."""
        reply = self._history_request("history", uid)
        rows = reply.get("revisions")
        return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []

    def get_revision(self, uid: str, index: int) -> VaultRecord:
        reply = self._history_request("revision", uid, index=index)
        return parse_get_output(str(reply.get("json") or ""))

    def _history_request(self, op: str, uid: str, **args: object) -> dict:
        if not _UID.fullmatch(uid):
            raise KeeperError("Refusing to fetch a record with an unexpected id")
        if self._worker is None:
            raise KeeperError("History needs the Keeper session, which is not running")
        return self._worker.request(op, timeout=60, uid=uid, **args)

    def update_record(self, uid: str, changes: dict) -> None:
        """Save changed fields on a record. Keeper keeps the old values as an earlier version."""
        if not _UID.fullmatch(uid):
            raise KeeperError("Refusing to edit a record with an unexpected id")
        self._edit_request("update", uid=uid, changes=_checked_changes(changes))

    def add_record(self, changes: dict, folder: str) -> str:
        """Add a login record to a client folder. Returns its uid."""
        if not _UID.fullmatch(folder):
            raise KeeperError("Choose a client folder")
        reply = self._edit_request("add", changes=_checked_changes(changes, creating=True), folder=folder)
        uid = str(reply.get("uid") or "")
        if not _UID.fullmatch(uid):
            raise KeeperError("Keeper did not say which record was added")
        return uid

    def _edit_request(self, op: str, **args: object) -> dict:
        if self._worker is None:
            raise KeeperError("Editing needs the Keeper session, which is not running")
        return self._worker.request(op, timeout=120, **args)

    def index_fillers(self) -> list[FillerEntry]:
        fillers, _docs = self.index_catalog()
        return fillers

    def sync(self) -> None:
        """Bring the in-memory vault up to date. Not part of opening a record."""
        if self._worker is None:
            raise KeeperError("The Keeper session is not running")
        self._worker.request("sync", timeout=180)

    def index_catalog(self) -> tuple[list[FillerEntry], list[SearchDoc]]:
        if self._worker is None:
            raise KeeperError("The Keeper session is not running")
        reply = self._worker.request("index", timeout=180)
        return _filler_entries(reply.get("fillers")), _search_docs(reply.get("docs"))

    def _run(self, args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [self.cli, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except FileNotFoundError as exc:
            raise KeeperError(f"Keeper CLI not found ({self.cli}). Install Keeper Commander.") from exc
        except subprocess.TimeoutExpired as exc:
            raise KeeperError("Keeper CLI timed out. Run `keeper login` if the session expired.") from exc
