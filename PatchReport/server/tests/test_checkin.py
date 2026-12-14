from __future__ import annotations

import json


def _auth():
    return {"Authorization": "Bearer test-checkin-token"}


def test_health(client):
    c, _main, _db = client
    res = c.get("/api/health")
    assert res.status_code == 200
    assert res.json()["app"] == "patchreport"


def test_checkin_requires_bearer(client):
    c, _main, _db = client
    res = c.post("/api/checkin", json={"hostname": "PC1", "status": "clean"})
    assert res.status_code == 401


def test_checkin_inserts_and_stores_source_ip(client):
    c, _main, db = client
    body = {
        "hostname": "PC1",
        "domain": "CONTOSO",
        "serial": "ABC123",
        "os_caption": "Windows 11",
        "os_build": "22631",
        "client": "Acme",
        "script_name": "Update-VulnSoftware.ps1",
        "script_version": "1.4.14",
        "product_id": "SevenZip",
        "mode": "update",
        "version_before": "23.01",
        "version_after": "24.08",
        "status": "patched",
        "exit_code": 0,
        "result_line": "RESULT: exit=0",
        "summary": "SevenZip updated",
        "client_timestamp": "2026-12-14T12:00:00",
    }
    res = c.post(
        "/api/checkin",
        data=json.dumps(body),
        headers={**_auth(), "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.9, 10.23.20.1"},
    )
    assert res.status_code == 200
    assert res.json()["ok"] is True
    with db.db() as conn:
        row = conn.execute("SELECT * FROM checkins WHERE id = ?", (res.json()["id"],)).fetchone()
    assert row["hostname"] == "PC1"
    assert row["client_name"] == "Acme"
    assert row["source_ip"] == "203.0.113.9"
    assert row["status"] == "patched"


def test_checkin_rejects_bad_status_and_secrets(client):
    c, _main, _db = client
    bad = c.post(
        "/api/checkin",
        json={"hostname": "PC1", "status": "ok"},
        headers=_auth(),
    )
    assert bad.status_code == 400
    secret = c.post(
        "/api/checkin",
        json={"hostname": "PC1", "status": "clean", "token": "nope"},
        headers=_auth(),
    )
    assert secret.status_code == 400


def test_checkin_token_cannot_read_dashboard(client):
    c, _main, _db = client
    c.post(
        "/api/checkin",
        json={"hostname": "PC1", "status": "clean", "product_id": "X"},
        headers=_auth(),
    )
    # Bearer is not a session; dashboard redirects to login.
    dash = c.get("/", follow_redirects=False)
    assert dash.status_code in (303, 302)
    assert "/login" in dash.headers.get("location", "")


def test_checkin_body_size_limit(client):
    c, _main, db = client
    # Content-Length alone should reject before reading.
    res = c.post(
        "/api/checkin",
        content=b"{}",
        headers={**_auth(), "Content-Type": "application/json", "Content-Length": str(db.MAX_BODY_BYTES + 1)},
    )
    assert res.status_code == 413


def test_rate_limit(client, monkeypatch):
    c, main, _db = client
    monkeypatch.setattr(main, "RATE_LIMIT", 3)
    monkeypatch.setattr(main, "RATE_WINDOW", 60)
    main._rate_hits.clear()
    for _ in range(3):
        ok = c.post(
            "/api/checkin",
            json={"hostname": "PC1", "status": "clean", "product_id": "A"},
            headers={**_auth(), "X-Forwarded-For": "198.51.100.2"},
        )
        assert ok.status_code == 200
    blocked = c.post(
        "/api/checkin",
        json={"hostname": "PC1", "status": "clean", "product_id": "A"},
        headers={**_auth(), "X-Forwarded-For": "198.51.100.2"},
    )
    assert blocked.status_code == 429
