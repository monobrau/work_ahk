"""On-disk copy of the vault search index, so search works right after a restart.

Holds what vault search already shows or matches (titles, folders, usernames, and the non-secret
field text). Passwords, two-factor secrets and macro sequences are never part of it. The file is
readable only by the user. It is replaced after every successful refresh.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict
from pathlib import Path

from .keeperfill import SearchDoc
from .paths import USER_DATA_DIR

log = logging.getLogger(__name__)

CACHE_PATH = USER_DATA_DIR / "keeper_index.json"
_VERSION = 1


def save_search_docs(docs: list[SearchDoc], path: Path = CACHE_PATH) -> None:
    payload = json.dumps({"version": _VERSION, "docs": [asdict(doc) for doc in docs]}, separators=(",", ":"))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(path.name + ".tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(temp, path)
        _restrict_user_file(path)
    except OSError:
        log.warning("Could not save the Keeper search index", exc_info=True)


def _restrict_user_file(path: Path) -> None:
    """The index holds titles, folders and usernames. Only this user should read it."""
    try:
        if os.name == "nt":
            user = os.environ.get("USERNAME")
            if not user:
                return
            import subprocess
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R)"],
                capture_output=True,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return
        os.chmod(path, 0o600)
    except OSError:
        log.warning("Could not restrict the Keeper search index")


def load_search_docs(path: Path = CACHE_PATH) -> list[SearchDoc] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != _VERSION or not isinstance(data.get("docs"), list):
        return None
    docs: list[SearchDoc] = []
    for row in data["docs"]:
        if isinstance(row, dict) and row.get("uid"):
            docs.append(
                SearchDoc(
                    uid=str(row["uid"]),
                    title=str(row.get("title") or ""),
                    text=str(row.get("text") or ""),
                    folder=str(row.get("folder") or ""),
                    login=str(row.get("login") or ""),
                )
            )
    return docs
