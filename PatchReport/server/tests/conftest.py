from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setenv("PATCHREPORT_DATA_DIR", str(data_dir))
    monkeypatch.setenv("PATCHREPORT_CHECKIN_TOKEN", "test-checkin-token")
    monkeypatch.setenv("PATCHREPORT_ADMIN_USER", "admin")
    monkeypatch.setenv("PATCHREPORT_ADMIN_PASSWORD", "test-admin-password")
    monkeypatch.setenv("PATCHREPORT_RATE_LIMIT", "100")

    # Import after env is set so DATA_DIR / init_db pick up the temp paths.
    import importlib
    import app.db as db_mod
    import app.main as main_mod

    importlib.reload(db_mod)
    importlib.reload(main_mod)

    with TestClient(main_mod.app) as test_client:
        yield test_client, main_mod, db_mod
