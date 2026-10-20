"""Non-secret vault metadata for Keeper Fill, and the logged-in Keeper session.

Passwords and other secret fields are never part of the rows built here.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import sys

from .keeperfill import filler_index_rows, parse_record, search_index_row

LOGIN_MSG = "Keeper is not logged in. Run `keeper login` in a terminal, then try again."


class SessionError(Exception):
    """The message is safe to show the user."""


class LoginRequired(SessionError):
    """There is no saved Keeper session; the user has to sign in again."""


def _record_data(raw: object) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def search_rows_from_cache(record_cache: dict, folders: dict[str, list[str]] | None = None) -> list[dict[str, str]]:
    folders = folders or {}
    rows: list[dict[str, str]] = []
    for uid, rec in record_cache.items():
        if not isinstance(rec, dict):
            continue
        data = _record_data(rec.get("data_unencrypted"))
        if not data:
            continue
        rows.append(search_index_row(str(uid), data, folders.get(str(uid))))
    return rows


FOLDER_SEP = " › "


def client_folders(folder_cache: dict) -> list[dict[str, str]]:
    """Top-level company folders. The vault root and folders inside a company are left out."""
    root_uids = {
        str(uid)
        for uid, folder in folder_cache.items()
        if getattr(folder, "type", None) == "/"
    }
    rows: list[dict[str, str]] = []
    for uid, folder in folder_cache.items():
        if getattr(folder, "type", None) not in ("shared_folder", "user_folder"):
            continue
        parent = str(getattr(folder, "parent_uid", None) or "")
        if parent and parent not in root_uids:
            continue
        name = str(getattr(folder, "name", "") or "").strip()
        folder_uid = str(getattr(folder, "uid", None) or uid or "").strip()
        if not name or not folder_uid:
            continue
        rows.append({"uid": folder_uid, "name": name})
    rows.sort(key=lambda row: row["name"].casefold())
    return rows


def folder_paths_by_record(folder_cache: dict, subfolder_record_cache: dict) -> dict[str, list[str]]:
    """Record uid -> folder paths such as "Client › Sub folder". The top level is the client."""

    def path(folder_uid: str) -> str:
        parts: list[str] = []
        seen: set[str] = set()
        while folder_uid and folder_uid in folder_cache and folder_uid not in seen:
            seen.add(folder_uid)
            folder = folder_cache[folder_uid]
            name = str(getattr(folder, "name", "") or "").strip()
            if name:
                parts.append(name)
            folder_uid = getattr(folder, "parent_uid", None) or ""
        return FOLDER_SEP.join(reversed(parts))

    paths: dict[str, list[str]] = {}
    for folder_uid, record_uids in subfolder_record_cache.items():
        folder_path = path(str(folder_uid))
        if not folder_path:
            continue
        for uid in record_uids:
            bucket = paths.setdefault(str(uid), [])
            if folder_path not in bucket:
                bucket.append(folder_path)
    return paths


def rows_from_cache(record_cache: dict) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for uid, rec in record_cache.items():
        if not isinstance(rec, dict):
            continue
        data = _record_data(rec.get("data_unencrypted"))
        if not data:
            continue
        rows.extend(filler_index_rows(str(uid), data))
    return rows


def _fingerprint(secret: object) -> str:
    """Six hex digits that tell two saved logins apart without revealing either."""
    return hashlib.sha256(str(secret or "").encode()).hexdigest()[:6] if secret else "none"


def _note(message: str) -> None:
    """One diagnostic line for the daemon log. Never a secret: links are removed and the text is short.

    pythonw has no console, so both streams can be None. Losing the note must not hide the login result.
    """
    stream = sys.stderr or sys.stdout
    if stream is None:
        return
    print("keeper session: " + re.sub(r"\S*://\S+", "<link>", message)[:300], file=stream, flush=True)


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def open_session():
    """Log in with the saved Keeper session and load the vault. Raises SessionError."""
    try:
        from keepercommander.__main__ import get_params_from_config
        from keepercommander import api
        from keepercommander.sync_down import sync_down
    except Exception as exc:
        raise SessionError(f"Keeper Commander is not available: {exc}") from exc

    params = get_params_from_config()
    if not getattr(params, "user", None) and isinstance(getattr(params, "config", None), dict):
        params.user = params.config.get("user") or ""
    if not params.user:
        # The daemon passes the user's main email when Commander's own config has no user.
        params.user = os.environ.get("WORKSHORTCUTS_KEEPER_USER", "")
    if not params.user:
        _note("no user in the Keeper config or the environment")
        raise LoginRequired(LOGIN_MSG)
    saved = _fingerprint(getattr(params, "clone_code", None))
    real_stdin = sys.stdin
    shown = io.StringIO()
    try:
        # With no saved session Commander prints an SSO login link and waits for a reply. The link must
        # not reach the daemon log, and the wait must not hang on the worker's request pipe, so the
        # prompt text is discarded and stdin is empty for the login: it fails at once with EOF.
        sys.stdin = io.StringIO("")
        with contextlib.redirect_stdout(shown), contextlib.redirect_stderr(shown):
            api.login(params)
    except (EOFError, KeyboardInterrupt) as exc:
        # Commander raises KeyboardInterrupt when Keeper wants SSO again and nobody can answer.
        _note(f"saved login {saved} was not accepted ({type(exc).__name__}); Commander said: {_last_line(shown.getvalue())}")
        raise LoginRequired(LOGIN_MSG) from exc
    except Exception as exc:
        message = str(exc)
        _note(f"login with saved login {saved} failed ({type(exc).__name__}: {message}); Commander said: {_last_line(shown.getvalue())}")
        if "EOF" in message or "SSO" in message:
            raise LoginRequired(LOGIN_MSG) from exc
        raise SessionError("Keeper login failed. Run `keeper login` in a terminal, then try again.") from exc
    finally:
        sys.stdin = real_stdin
    if not getattr(params, "session_token", None):
        _note(f"login with saved login {saved} gave no session")
        raise LoginRequired(LOGIN_MSG)
    _note(f"logged in with saved login {saved}; the saved login is now {_fingerprint(getattr(params, 'clone_code', None))}")
    if not (getattr(params, "record_cache", None) or {}):
        try:
            sync_down(params)
        except Exception as exc:
            raise SessionError(f"Keeper sync failed ({type(exc).__name__}).") from exc
    return params


def revision_data(revision: dict, uid: str) -> dict | None:
    """One history revision as the record shape `parse_record` reads. None if it can't be read."""
    data = _record_data(revision.get("data_unencrypted"))
    if not data:
        return None
    extra = _record_data(revision.get("extra_unencrypted"))
    if "fields" not in data and ("secret1" in data or "secret2" in data):  # legacy v2 record
        custom = {
            str(item.get("name")): item.get("value")
            for item in data.get("custom") or []
            if isinstance(item, dict) and item.get("name")
        }
        data = {
            "title": data.get("title"),
            "login": data.get("secret1"),
            "password": data.get("secret2"),
            "login_url": data.get("link"),
            "notes": data.get("notes"),
            "custom": data.get("custom") or [],
            "custom_fields": custom,
        }
    if extra:
        data = {**data, "extra": extra}
    return {**data, "record_uid": uid}


_CRED_NAMES = (("login", "login"), ("password", "password"), ("totp", "token"))


def credential_runs(history: list[dict], uid: str) -> list[dict]:
    """Collapse a newest-first revision list into the distinct login/password/token sets.

    Edits that only touched notes or titles fold into the credentials they sat beside. Each
    entry names what differs from the next older set but never carries a secret value.
    """
    runs: list[dict] = []
    creds: list[tuple[str, ...]] = []
    total = len(history)
    for index, revision in enumerate(history):
        data = revision_data(revision, uid)
        if data is None:
            continue
        record = parse_record(data)
        current = tuple(getattr(record, attr) for attr, _label in _CRED_NAMES)
        modified = revision.get("client_modified_time") or 0
        entry = {
            "index": index,
            "version": "Current" if index == 0 else f"V.{total - index}",
            "time": int(modified / 1000) if modified else 0,
            "by": str(revision.get("user_name") or ""),
        }
        if runs and creds[-1] == current:
            # Describe the set by the revision that first saved it (the current set stays "Current").
            keep = {key: runs[-1][key] for key in ("index", "version")} if len(runs) == 1 else {}
            runs[-1].update(entry)
            runs[-1].update(keep)
            continue
        runs.append(entry)
        creds.append(current)
    for position, entry in enumerate(runs):
        older = creds[position + 1] if position + 1 < len(creds) else None
        entry["changed"] = (
            []
            if older is None
            else [label for (_attr, label), new, old in zip(_CRED_NAMES, creds[position], older) if new != old]
        )
    return runs
