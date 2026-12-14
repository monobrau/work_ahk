"""SQLite helpers and schema for PatchReport."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DATA_DIR = Path(os.environ.get("PATCHREPORT_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
DB_PATH = DATA_DIR / "patchreport.db"
SECRET_PATH = DATA_DIR / "secret"

VALID_STATUSES = frozenset(
    {"patched", "clean", "still-needed", "manual", "restart-needed", "error"}
)
VALID_MODES = frozenset({"check-only", "update", "repair"})
OUTSTANDING_STATUSES = frozenset({"still-needed", "manual", "restart-needed", "error"})

# Keep check-in bodies bounded (bytes of UTF-8 JSON is enforced separately).
MAX_SUMMARY_CHARS = 2048
MAX_FIELD_CHARS = 512
MAX_RESULT_LINE_CHARS = 1024
MAX_BODY_BYTES = 32_768


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, _digest = stored.split("$", 1)
    except ValueError:
        return False
    return secrets.compare_digest(hash_password(password, salt), stored)


def connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def db() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def ensure_secret() -> str:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_PATH.exists():
        return SECRET_PATH.read_text(encoding="utf-8").strip()
    secret = secrets.token_hex(32)
    SECRET_PATH.write_text(secret, encoding="utf-8")
    try:
        os.chmod(SECRET_PATH, 0o600)
    except OSError:
        pass
    return secret


def load_dotenv() -> None:
    """Load KEY=VALUE lines from DATA_DIR/.env into os.environ (no override)."""
    path = DATA_DIR / ".env"
    if not path.is_file():
        return
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        if key and key not in os.environ:
            os.environ[key] = value


def checkin_token() -> str:
    return (os.environ.get("PATCHREPORT_CHECKIN_TOKEN") or "").strip()


def init_db() -> dict[str, str] | None:
    """Create schema and seed the first admin. Returns bootstrap creds if created."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    load_dotenv()
    bootstrap: dict[str, str] | None = None
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checkins (
                id INTEGER PRIMARY KEY,
                received_at TEXT NOT NULL,
                client_timestamp TEXT,
                hostname TEXT NOT NULL,
                domain TEXT NOT NULL DEFAULT '',
                serial TEXT NOT NULL DEFAULT '',
                os_caption TEXT NOT NULL DEFAULT '',
                os_build TEXT NOT NULL DEFAULT '',
                client_name TEXT NOT NULL DEFAULT '',
                sc_session TEXT NOT NULL DEFAULT '',
                script_name TEXT NOT NULL DEFAULT '',
                script_version TEXT NOT NULL DEFAULT '',
                product_id TEXT NOT NULL DEFAULT '',
                mode TEXT NOT NULL DEFAULT '',
                version_before TEXT NOT NULL DEFAULT '',
                version_after TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                exit_code INTEGER,
                result_line TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT '',
                source_ip TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_checkins_received ON checkins(received_at DESC);
            CREATE INDEX IF NOT EXISTS idx_checkins_host_product ON checkins(hostname, product_id, received_at DESC);
            CREATE INDEX IF NOT EXISTS idx_checkins_client ON checkins(client_name);
            CREATE INDEX IF NOT EXISTS idx_checkins_status ON checkins(status);
            CREATE INDEX IF NOT EXISTS idx_checkins_product ON checkins(product_id);
            """
        )
        existing = conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
        if existing == 0:
            username = os.environ.get("PATCHREPORT_ADMIN_USER", "admin").strip() or "admin"
            password = os.environ.get("PATCHREPORT_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
            now = utcnow()
            conn.execute(
                """
                INSERT INTO users (username, display_name, password_hash, is_admin, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (username, "Admin", hash_password(password), now),
            )
            bootstrap = {"username": username, "password": password}
            note = DATA_DIR / "bootstrap.txt"
            note.write_text(
                f"PatchReport first-run admin\nusername: {username}\npassword: {password}\n"
                "Change this password after first login. Delete this file when done.\n",
                encoding="utf-8",
            )
            try:
                os.chmod(note, 0o600)
            except OSError:
                pass
    return bootstrap


def user_public(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row) if not isinstance(row, dict) else row
    return {
        "id": data["id"],
        "username": data["username"],
        "display_name": data["display_name"],
        "is_admin": bool(data["is_admin"]),
    }


def clip(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    text = text.strip()
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def insert_checkin(conn: sqlite3.Connection, fields: dict[str, Any], source_ip: str) -> int:
    cur = conn.execute(
        """
        INSERT INTO checkins (
            received_at, client_timestamp, hostname, domain, serial,
            os_caption, os_build, client_name, sc_session,
            script_name, script_version, product_id, mode,
            version_before, version_after, status, exit_code,
            result_line, summary, source_ip
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            utcnow(),
            clip(fields.get("client_timestamp"), MAX_FIELD_CHARS),
            clip(fields.get("hostname"), MAX_FIELD_CHARS) or "unknown",
            clip(fields.get("domain"), MAX_FIELD_CHARS),
            clip(fields.get("serial"), MAX_FIELD_CHARS),
            clip(fields.get("os_caption"), MAX_FIELD_CHARS),
            clip(fields.get("os_build"), MAX_FIELD_CHARS),
            clip(fields.get("client_name") or fields.get("client"), MAX_FIELD_CHARS),
            clip(fields.get("sc_session"), MAX_FIELD_CHARS),
            clip(fields.get("script_name"), MAX_FIELD_CHARS),
            clip(fields.get("script_version"), MAX_FIELD_CHARS),
            clip(fields.get("product_id"), MAX_FIELD_CHARS),
            clip(fields.get("mode"), MAX_FIELD_CHARS),
            clip(fields.get("version_before"), MAX_FIELD_CHARS),
            clip(fields.get("version_after"), MAX_FIELD_CHARS),
            clip(fields.get("status"), MAX_FIELD_CHARS),
            fields.get("exit_code"),
            clip(fields.get("result_line"), MAX_RESULT_LINE_CHARS),
            clip(fields.get("summary"), MAX_SUMMARY_CHARS),
            clip(source_ip, 128),
        ),
    )
    return int(cur.lastrowid)


def _filter_clauses(
    *,
    client: str = "",
    product: str = "",
    status: str = "",
    date_from: str = "",
    date_to: str = "",
    outstanding: bool = False,
    prefix: str = "",
) -> tuple[str, list[Any]]:
    p = f"{prefix}." if prefix else ""
    clauses: list[str] = []
    params: list[Any] = []
    if client:
        clauses.append(f"{p}client_name = ?")
        params.append(client)
    if product:
        clauses.append(f"{p}product_id = ?")
        params.append(product)
    if status:
        clauses.append(f"{p}status = ?")
        params.append(status)
    if date_from:
        clauses.append(f"{p}received_at >= ?")
        params.append(date_from)
    if date_to:
        # Inclusive end-of-day if bare date.
        end = date_to if "T" in date_to else f"{date_to}T23:59:59"
        clauses.append(f"{p}received_at <= ?")
        params.append(end)
    if outstanding:
        placeholders = ",".join("?" * len(OUTSTANDING_STATUSES))
        clauses.append(f"{p}status IN ({placeholders})")
        params.extend(sorted(OUTSTANDING_STATUSES))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def list_history(
    conn: sqlite3.Connection,
    *,
    client: str = "",
    product: str = "",
    status: str = "",
    date_from: str = "",
    date_to: str = "",
    outstanding: bool = False,
    limit: int = 500,
) -> list[dict[str, Any]]:
    where, params = _filter_clauses(
        client=client,
        product=product,
        status=status,
        date_from=date_from,
        date_to=date_to,
        outstanding=outstanding,
    )
    rows = conn.execute(
        f"""
        SELECT * FROM checkins
        {where}
        ORDER BY received_at DESC, id DESC
        LIMIT ?
        """,
        [*params, max(1, min(limit, 5000))],
    ).fetchall()
    return [dict(r) for r in rows]


def list_latest(
    conn: sqlite3.Connection,
    *,
    client: str = "",
    product: str = "",
    status: str = "",
    date_from: str = "",
    date_to: str = "",
    outstanding: bool = False,
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Latest check-in per hostname + product_id, then apply filters."""
    where, params = _filter_clauses(
        client=client,
        product=product,
        status=status,
        date_from=date_from,
        date_to=date_to,
        outstanding=outstanding,
        prefix="c",
    )
    rows = conn.execute(
        f"""
        SELECT c.* FROM checkins c
        INNER JOIN (
            SELECT COALESCE(client_name, '') AS client_name, hostname, product_id, MAX(id) AS max_id
            FROM checkins
            GROUP BY COALESCE(client_name, ''), hostname, product_id
        ) latest ON c.id = latest.max_id
        {where}
        ORDER BY c.received_at DESC, c.id DESC
        LIMIT ?
        """,
        [*params, max(1, min(limit, 5000))],
    ).fetchall()
    return [dict(r) for r in rows]


def distinct_values(conn: sqlite3.Connection, column: str) -> list[str]:
    if column not in {"client_name", "product_id", "status"}:
        return []
    rows = conn.execute(
        f"""
        SELECT DISTINCT {column} AS v FROM checkins
        WHERE {column} IS NOT NULL AND TRIM({column}) != ''
        ORDER BY v COLLATE NOCASE
        """
    ).fetchall()
    return [r["v"] for r in rows]
