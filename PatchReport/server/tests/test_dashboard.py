from __future__ import annotations


def _login(c):
    page = c.get("/login")
    assert page.status_code == 200
    # Session cookie set; pull csrf from the form.
    csrf = page.text.split('name="csrf_token" value="')[1].split('"')[0]
    res = c.post(
        "/login",
        data={"username": "admin", "password": "test-admin-password", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert res.status_code == 303
    return csrf


def _seed(c):
    headers = {"Authorization": "Bearer test-checkin-token"}
    samples = [
        {"hostname": "A", "client": "Acme", "product_id": "SevenZip", "status": "patched", "mode": "update"},
        {"hostname": "A", "client": "Acme", "product_id": "SevenZip", "status": "still-needed", "mode": "check-only"},
        {"hostname": "B", "client": "Beta", "product_id": "NemesIIS", "status": "restart-needed", "mode": "repair"},
        {"hostname": "C", "client": "Acme", "product_id": "Chrome", "status": "clean", "mode": "check-only"},
    ]
    for body in samples:
        assert c.post("/api/checkin", json=body, headers=headers).status_code == 200


def test_login_csrf_and_latest_view(client):
    c, _main, _db = client
    _seed(c)
    _login(c)
    page = c.get("/?view=latest")
    assert page.status_code == 200
    # Latest for A/SevenZip is still-needed (second insert).
    assert "still-needed" in page.text
    assert "SevenZip" in page.text


def test_outstanding_and_csv(client):
    c, _main, _db = client
    _seed(c)
    _login(c)
    page = c.get("/?view=outstanding")
    assert page.status_code == 200
    assert "still-needed" in page.text
    assert "restart-needed" in page.text
    # Clean/patched latest rows should not appear as outstanding for those products.
    csv = c.get("/export.csv?view=outstanding")
    assert csv.status_code == 200
    assert "text/csv" in csv.headers["content-type"]
    text = csv.text
    assert "still-needed" in text
    assert "restart-needed" in text


def test_history_filter_by_client(client):
    c, _main, _db = client
    _seed(c)
    _login(c)
    page = c.get("/?view=history&client=Beta")
    assert page.status_code == 200
    assert "NemesIIS" in page.text
    # Product filter still lists all products; table body should only show Beta rows.
    assert "<td>B</td>" in page.text
    assert "<td>A</td>" not in page.text


def test_latest_keeps_same_hostname_per_client(client):
    c, _main, _db = client
    headers = {"Authorization": "Bearer test-checkin-token"}
    assert c.post(
        "/api/checkin",
        json={"hostname": "SAME", "client": "Acme", "product_id": "SevenZip", "status": "patched"},
        headers=headers,
    ).status_code == 200
    assert c.post(
        "/api/checkin",
        json={"hostname": "SAME", "client": "Beta", "product_id": "SevenZip", "status": "still-needed"},
        headers=headers,
    ).status_code == 200
    _login(c)
    acme = c.get("/?view=latest&client=Acme")
    beta = c.get("/?view=latest&client=Beta")
    assert "patched" in acme.text
    assert "still-needed" in beta.text


def test_csv_neutralizes_formula_cells(client):
    c, _main, _db = client
    headers = {"Authorization": "Bearer test-checkin-token"}
    assert c.post(
        "/api/checkin",
        json={
            "hostname": "PC1",
            "status": "clean",
            "product_id": "X",
            "summary": "=cmd|'/c calc'!A1",
        },
        headers=headers,
    ).status_code == 200
    _login(c)
    csv_text = c.get("/export.csv?view=history").text
    assert "'=cmd|'/c calc'!A1" in csv_text or csv_text.count("=cmd") == 0 or "'=" in csv_text


def test_logout_requires_csrf(client):
    c, _main, _db = client
    csrf = _login(c)
    bad = c.post("/logout", data={"csrf_token": "nope"}, follow_redirects=False)
    assert bad.status_code == 403
    ok = c.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert ok.status_code == 303
