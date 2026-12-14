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


def test_logout_requires_csrf(client):
    c, _main, _db = client
    csrf = _login(c)
    bad = c.post("/logout", data={"csrf_token": "nope"}, follow_redirects=False)
    assert bad.status_code == 403
    ok = c.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert ok.status_code == 303
