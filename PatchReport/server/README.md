# PatchReport server

FastAPI + SQLite + vanilla JS collector for ScreenConnect remediation check-ins.

- **Write path:** `POST /api/checkin` with `Authorization: Bearer <PATCHREPORT_CHECKIN_TOKEN>` (insert only).
- **Read path:** username/password dashboard (session cookie + CSRF on forms). Latest-per-device-product, full history, outstanding view, CSV export.
- **Lab deploy:** [deploy/linux/README.md](deploy/linux/README.md) — systemd on `webapps` (`10.23.20.110:8095`), Caddy at `https://patchreport.lab.river-run.com`.

## Local run

```bash
cd PatchReport/server
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export PATCHREPORT_DATA_DIR="$PWD/data"
export PATCHREPORT_CHECKIN_TOKEN=dev-checkin-token
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8095
```

Open http://127.0.0.1:8095/ — first-run admin is printed to the console and written to `data/bootstrap.txt`.

## Tests

```bash
cd PatchReport/server
.venv/bin/pip install -r requirements.txt
PATCHREPORT_CHECKIN_TOKEN=test-token .venv/bin/pytest -q
```
