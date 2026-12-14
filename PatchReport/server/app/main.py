"""PatchReport web app — write-only check-ins + read-only dashboard."""

from __future__ import annotations

import csv
import io
import json
import os
import secrets
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import urlencode

from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from pathlib import Path

from . import db

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_USER = "user_id"
SESSION_CSRF = "csrf_token"
RATE_LIMIT = int(os.environ.get("PATCHREPORT_RATE_LIMIT", "60"))
RATE_WINDOW = int(os.environ.get("PATCHREPORT_RATE_WINDOW_SECONDS", "60"))

# In-memory per-IP timestamps for /api/checkin.
_rate_hits: dict[str, deque[float]] = defaultdict(deque)

bootstrap_creds = db.init_db()
app = FastAPI(title="PatchReport", docs_url=None, redoc_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=db.ensure_secret(),
    session_cookie="patchreport_session",
    same_site="lax",
    https_only=False,
    max_age=60 * 60 * 24 * 14,
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def client_ip(request: Request) -> str:
    """Honor X-Forwarded-For / X-Real-IP from the OPNsense Caddy reverse proxy."""
    forwarded = request.headers.get("x-forwarded-for") or ""
    if forwarded:
        # Left-most is the original client when Caddy appends.
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    real = (request.headers.get("x-real-ip") or "").strip()
    if real:
        return real
    if request.client and request.client.host:
        return request.client.host
    return ""


def check_rate_limit(ip: str) -> None:
    now = time.monotonic()
    bucket = _rate_hits[ip or "unknown"]
    while bucket and (now - bucket[0]) > RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    bucket.append(now)


def current_user(request: Request) -> dict[str, Any]:
    user_id = request.session.get(SESSION_USER)
    if not user_id:
        raise HTTPException(status_code=401, detail="Sign in required")
    with db.db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Sign in required")
    return db.user_public(row)


def ensure_csrf(request: Request) -> str:
    token = request.session.get(SESSION_CSRF)
    if not token:
        token = secrets.token_urlsafe(32)
        request.session[SESSION_CSRF] = token
    return token


def require_csrf(request: Request, submitted: str | None) -> None:
    expected = request.session.get(SESSION_CSRF)
    if not expected or not submitted or not secrets.compare_digest(str(submitted), str(expected)):
        raise HTTPException(status_code=403, detail="CSRF check failed")


def require_checkin_token(request: Request) -> None:
    expected = db.checkin_token()
    if not expected:
        raise HTTPException(status_code=503, detail="Check-in token not configured")
    auth = request.headers.get("authorization") or ""
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer token required")
    provided = auth[7:].strip()
    if not provided or not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid token")


def validate_checkin_body(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON object required")
    hostname = db.clip(payload.get("hostname"), db.MAX_FIELD_CHARS)
    if not hostname:
        raise HTTPException(status_code=400, detail="hostname required")
    status = db.clip(payload.get("status"), db.MAX_FIELD_CHARS).lower()
    if status not in db.VALID_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"status must be one of: {', '.join(sorted(db.VALID_STATUSES))}",
        )
    mode = db.clip(payload.get("mode"), db.MAX_FIELD_CHARS).lower()
    if mode and mode not in db.VALID_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"mode must be one of: {', '.join(sorted(db.VALID_MODES))}",
        )
    exit_code = payload.get("exit_code")
    if exit_code is not None and exit_code != "":
        try:
            exit_code = int(exit_code)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="exit_code must be an integer") from exc
    else:
        exit_code = None
    # Reject obvious secret-looking keys; never store them.
    forbidden = {"password", "token", "secret", "api_key", "apikey", "authorization", "bearer"}
    for key in payload:
        if str(key).lower().replace("-", "_") in forbidden:
            raise HTTPException(status_code=400, detail=f"Field not allowed: {key}")
    return {
        "client_timestamp": payload.get("client_timestamp") or payload.get("timestamp"),
        "hostname": hostname,
        "domain": payload.get("domain"),
        "serial": payload.get("serial"),
        "os_caption": payload.get("os_caption"),
        "os_build": payload.get("os_build"),
        "client_name": payload.get("client_name") or payload.get("client"),
        "sc_session": payload.get("sc_session") or payload.get("screenconnect_session"),
        "script_name": payload.get("script_name"),
        "script_version": payload.get("script_version"),
        "product_id": payload.get("product_id") or payload.get("product"),
        "mode": mode,
        "version_before": payload.get("version_before"),
        "version_after": payload.get("version_after"),
        "status": status,
        "exit_code": exit_code,
        "result_line": payload.get("result_line"),
        "summary": payload.get("summary"),
    }


def query_filters(request: Request) -> dict[str, Any]:
    q = request.query_params
    view = (q.get("view") or "latest").strip() or "latest"
    raw_limit = (q.get("limit") or "").strip()
    try:
        limit = int(raw_limit) if raw_limit else (2000 if view == "history" else 500)
    except ValueError:
        limit = 2000 if view == "history" else 500
    limit = max(1, min(limit, 5000))
    return {
        "client": (q.get("client") or "").strip(),
        "product": (q.get("product") or "").strip(),
        "status": (q.get("status") or "").strip(),
        "date_from": (q.get("date_from") or "").strip(),
        "date_to": (q.get("date_to") or "").strip(),
        "outstanding": (q.get("view") or "") == "outstanding" or (q.get("outstanding") or "") == "1",
        "view": view,
        "limit": limit,
    }


def rows_for_filters(conn: Any, filters: dict[str, Any]) -> list[dict[str, Any]]:
    common = {
        "client": filters["client"],
        "product": filters["product"],
        "status": filters["status"],
        "date_from": filters["date_from"],
        "date_to": filters["date_to"],
        "outstanding": filters["outstanding"] or filters["view"] == "outstanding",
        "limit": filters.get("limit", 500),
    }
    if filters["view"] == "history":
        return db.list_history(conn, **common)
    # latest + outstanding both use latest-per-device-product
    return db.list_latest(conn, **common)


def _csv_cell(value: Any) -> str:
    """Neutralize formula-leading values so spreadsheet apps do not evaluate them."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def csv_response(rows: list[dict[str, Any]], filename: str) -> StreamingResponse:
    fields = [
        "id",
        "received_at",
        "client_timestamp",
        "hostname",
        "domain",
        "serial",
        "os_caption",
        "os_build",
        "client_name",
        "sc_session",
        "script_name",
        "script_version",
        "product_id",
        "mode",
        "version_before",
        "version_after",
        "status",
        "exit_code",
        "result_line",
        "summary",
        "source_ip",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: _csv_cell(row.get(k, "")) for k in fields})
    data = buf.getvalue().encode("utf-8")

    def gen():
        yield data

    return StreamingResponse(
        gen(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"ok": True, "app": "patchreport"}


@app.post("/api/checkin")
async def checkin(request: Request) -> dict[str, Any]:
    """Write-only ingest. Authenticated by bearer token; never returns stored rows."""
    require_checkin_token(request)
    ip = client_ip(request)
    check_rate_limit(ip)
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > db.MAX_BODY_BYTES:
                raise HTTPException(status_code=413, detail="Body too large")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from exc
    # Stream with a hard cap so missing/lying Content-Length cannot allocate unboundedly.
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > db.MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Body too large")
        chunks.append(chunk)
    raw = b"".join(chunks)
    try:
        payload = json.loads(raw.decode("utf-8") if raw else "null")
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON") from exc
    fields = validate_checkin_body(payload)
    with db.db() as conn:
        row_id = db.insert_checkin(conn, fields, ip)
    return {"ok": True, "id": row_id}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> HTMLResponse:
    if request.session.get(SESSION_USER):
        return RedirectResponse("/", status_code=303)
    csrf = ensure_csrf(request)
    err = (request.query_params.get("error") or "").strip()
    err_html = f'<p class="error">{_escape(err)}</p>' if err else ""
    html = (STATIC_DIR / "login.html").read_text(encoding="utf-8")
    html = html.replace("{{CSRF}}", csrf).replace("{{ERROR}}", err_html)
    return HTMLResponse(html)


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


@app.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
) -> Response:
    require_csrf(request, csrf_token)
    username = username.strip()
    if not username or not password:
        return RedirectResponse("/login?error=Username+and+password+required", status_code=303)
    with db.db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not row or not db.verify_password(password, row["password_hash"]):
            return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)
        request.session[SESSION_USER] = row["id"]
        ensure_csrf(request)
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request, csrf_token: str = Form("")) -> Response:
    require_csrf(request, csrf_token)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> Response:
    try:
        user = current_user(request)
    except HTTPException:
        return RedirectResponse("/login", status_code=303)
    csrf = ensure_csrf(request)
    filters = query_filters(request)
    with db.db() as conn:
        rows = rows_for_filters(conn, filters)
        clients = db.distinct_values(conn, "client_name")
        products = db.distinct_values(conn, "product_id")
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    truncated = ""
    if len(rows) >= filters["limit"]:
        truncated = (
            f" (showing newest {filters['limit']}; "
            f"raise limit= up to 5000 or narrow the date filter)"
        )
    html = (
        html.replace("{{CSRF}}", csrf)
        .replace("{{USER}}", _escape(user["display_name"] or user["username"]))
        .replace("{{CLIENT_OPTIONS}}", _options(clients, filters["client"]))
        .replace("{{PRODUCT_OPTIONS}}", _options(products, filters["product"]))
        .replace("{{STATUS_OPTIONS}}", _options(sorted(db.VALID_STATUSES), filters["status"]))
        .replace("{{DATE_FROM}}", _escape(filters["date_from"]))
        .replace("{{DATE_TO}}", _escape(filters["date_to"]))
        .replace("{{VIEW_LATEST}}", "selected" if filters["view"] == "latest" else "")
        .replace("{{VIEW_HISTORY}}", "selected" if filters["view"] == "history" else "")
        .replace("{{VIEW_OUTSTANDING}}", "selected" if filters["view"] == "outstanding" else "")
        .replace("{{ROWS}}", _rows_html(rows))
        .replace("{{COUNT}}", str(len(rows)))
        .replace("{{TRUNCATED}}", truncated)
        .replace("{{EXPORT_QS}}", urlencode({k: v for k, v in {
            "view": filters["view"],
            "client": filters["client"],
            "product": filters["product"],
            "status": filters["status"],
            "date_from": filters["date_from"],
            "date_to": filters["date_to"],
            "outstanding": "1" if filters["outstanding"] else "",
            "limit": str(filters["limit"]),
        }.items() if v}))
    )
    return HTMLResponse(html)


def _options(values: list[str], selected: str) -> str:
    parts = ['<option value="">(all)</option>']
    for value in values:
        sel = " selected" if value == selected else ""
        parts.append(f'<option value="{_escape(value)}"{sel}>{_escape(value)}</option>')
    return "\n".join(parts)


def _rows_html(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return '<tr><td colspan="12" class="empty">No check-ins match this filter.</td></tr>'
    parts: list[str] = []
    for row in rows:
        parts.append(
            "<tr>"
            f"<td>{_escape(str(row.get('received_at') or ''))}</td>"
            f"<td>{_escape(str(row.get('hostname') or ''))}</td>"
            f"<td>{_escape(str(row.get('client_name') or ''))}</td>"
            f"<td>{_escape(str(row.get('product_id') or ''))}</td>"
            f"<td class=\"st-{_escape(str(row.get('status') or ''))}\">{_escape(str(row.get('status') or ''))}</td>"
            f"<td>{_escape(str(row.get('mode') or ''))}</td>"
            f"<td>{_escape(str(row.get('version_before') or ''))}</td>"
            f"<td>{_escape(str(row.get('version_after') or ''))}</td>"
            f"<td>{_escape(str(row.get('script_name') or ''))} {_escape(str(row.get('script_version') or ''))}</td>"
            f"<td>{_escape(str(row.get('os_caption') or ''))} {_escape(str(row.get('os_build') or ''))}</td>"
            f"<td>{_escape(str(row.get('exit_code') if row.get('exit_code') is not None else ''))}</td>"
            f"<td class=\"sum\">{_escape(str(row.get('summary') or row.get('result_line') or ''))}</td>"
            "</tr>"
        )
    return "\n".join(parts)


@app.get("/export.csv")
def export_csv(request: Request) -> Response:
    try:
        current_user(request)
    except HTTPException:
        return RedirectResponse("/login", status_code=303)
    filters = query_filters(request)
    with db.db() as conn:
        rows = rows_for_filters(conn, filters)
    name = "patchreport-outstanding.csv" if filters["view"] == "outstanding" else "patchreport-export.csv"
    return csv_response(rows, name)


@app.post("/api/me/password")
def change_password(request: Request, payload: dict[str, Any]) -> dict[str, bool]:
    user = current_user(request)
    require_csrf(request, payload.get("csrf_token"))
    current = payload.get("current_password") or ""
    new = payload.get("new_password") or ""
    if len(str(new)) < 8:
        raise HTTPException(status_code=400, detail="New password must be at least 8 characters")
    with db.db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        if not row or not db.verify_password(str(current), row["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is wrong")
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (db.hash_password(str(new)), user["id"]),
        )
    note = db.DATA_DIR / "bootstrap.txt"
    if note.exists():
        try:
            note.unlink()
        except OSError:
            pass
    return {"ok": True}


if bootstrap_creds:
    print(
        f"\nPatchReport first-run admin created: {bootstrap_creds['username']} / {bootstrap_creds['password']}\n"
        f"Also written to {db.DATA_DIR / 'bootstrap.txt'}\n"
        "Set PATCHREPORT_CHECKIN_TOKEN before accepting check-ins.\n",
        flush=True,
    )
