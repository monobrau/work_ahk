"""FastAPI backend for the Work Shortcuts configuration GUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from workshortcuts import ai as ai_mod
from workshortcuts import conflicts
from workshortcuts.config import Config
from workshortcuts.paths import CONFIG_PATH
from workshortcuts.rulestore import RuleStore

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="Work Shortcuts Config", version="2.1.0")
_store = RuleStore()
_config = Config()


class HotstringPayload(BaseModel):
    rule: dict[str, Any]


class HotkeyPayload(BaseModel):
    rule: dict[str, Any]


class PhraseBanksPayload(BaseModel):
    banks: dict[str, list[str]]


class ConfigPayload(BaseModel):
    data: dict[str, dict[str, Any]]


class ApiKeyPayload(BaseModel):
    api_key: str = Field(default="", min_length=0)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/config")
def get_config() -> dict[str, Any]:
    _config.reload()
    return {"path": str(CONFIG_PATH), "data": _config.as_dict()}


@app.put("/api/config")
def put_config(payload: ConfigPayload) -> dict[str, str]:
    _config.replace_all(payload.data)
    return {"status": "saved"}


@app.get("/api/hotstrings")
def get_hotstrings() -> dict[str, Any]:
    _store.reload()
    return {"hotstrings": _store.hotstrings}


@app.put("/api/hotstrings")
def put_hotstrings(payload: dict[str, Any]) -> dict[str, Any]:
    hotstrings = payload.get("hotstrings")
    if not isinstance(hotstrings, list):
        raise HTTPException(400, "hotstrings must be a list")
    report = conflicts.check_self_conflicts(hotstrings, _store.hotkeys)
    errors = [i for i in report if i["severity"] == "error"]
    if errors:
        raise HTTPException(400, detail={"errors": errors})
    _store.save_hotstrings(hotstrings)
    return {"status": "saved", "count": len(hotstrings)}


@app.post("/api/hotstrings")
def upsert_hotstring(payload: HotstringPayload) -> dict[str, str]:
    rule = payload.rule
    if not rule.get("id") or not rule.get("trigger"):
        raise HTTPException(400, "id and trigger are required")
    tentative = [r for r in _store.hotstrings if r.get("id") != rule["id"]] + [rule]
    report = conflicts.check_self_conflicts(tentative, _store.hotkeys)
    errors = [i for i in report if i["severity"] == "error"]
    if errors:
        raise HTTPException(400, detail={"errors": errors})
    _store.upsert_hotstring(rule)
    return {"status": "saved"}


@app.delete("/api/hotstrings/{rule_id}")
def delete_hotstring(rule_id: str) -> dict[str, str]:
    if not _store.delete_hotstring(rule_id):
        raise HTTPException(404, "not found")
    return {"status": "deleted"}


@app.get("/api/hotkeys")
def get_hotkeys() -> dict[str, Any]:
    _store.reload()
    return {"hotkeys": _store.hotkeys}


@app.put("/api/hotkeys")
def put_hotkeys(payload: dict[str, Any]) -> dict[str, Any]:
    hotkeys = payload.get("hotkeys")
    if not isinstance(hotkeys, list):
        raise HTTPException(400, "hotkeys must be a list")
    report = conflicts.check_self_conflicts(_store.hotstrings, hotkeys)
    errors = [i for i in report if i["severity"] == "error"]
    if errors:
        raise HTTPException(400, detail={"errors": errors})
    _store.save_hotkeys(hotkeys)
    return {"status": "saved", "count": len(hotkeys)}


@app.post("/api/hotkeys")
def upsert_hotkey(payload: HotkeyPayload) -> dict[str, str]:
    rule = payload.rule
    if not rule.get("id") or not rule.get("combo"):
        raise HTTPException(400, "id and combo are required")
    tentative = [r for r in _store.hotkeys if r.get("id") != rule["id"]] + [rule]
    report = conflicts.check_self_conflicts(_store.hotstrings, tentative)
    errors = [i for i in report if i["severity"] == "error"]
    if errors:
        raise HTTPException(400, detail={"errors": errors})
    _store.upsert_hotkey(rule)
    return {"status": "saved"}


@app.delete("/api/hotkeys/{rule_id}")
def delete_hotkey(rule_id: str) -> dict[str, str]:
    if not _store.delete_hotkey(rule_id):
        raise HTTPException(404, "not found")
    return {"status": "deleted"}


@app.get("/api/phrase-banks")
def get_phrase_banks() -> dict[str, Any]:
    _store.reload()
    return {"banks": _store.phrase_banks}


@app.put("/api/phrase-banks")
def put_phrase_banks(payload: PhraseBanksPayload) -> dict[str, str]:
    _store.save_phrase_banks(payload.banks)
    return {"status": "saved"}


@app.get("/api/conflicts")
def get_conflicts() -> dict[str, Any]:
    _store.reload()
    return conflicts.check_all(_store.hotstrings, _store.hotkeys)


@app.get("/api/ai/status")
def ai_status() -> dict[str, Any]:
    return {"configured": ai_mod.has_api_key()}


@app.post("/api/ai/key")
def set_ai_key(payload: ApiKeyPayload) -> dict[str, Any]:
    key = payload.api_key.strip()
    if not key:
        raise HTTPException(400, "api_key is required")
    ai_mod.set_api_key(key)
    return {"status": "saved", "configured": True}


@app.delete("/api/ai/key")
def delete_ai_key() -> dict[str, str]:
    ai_mod.clear_api_key()
    return {"status": "deleted"}


@app.post("/api/ai/test")
def test_ai_key(payload: ApiKeyPayload | None = None) -> dict[str, Any]:
    key = payload.api_key.strip() if payload and payload.api_key else None
    return ai_mod.test_api_key(key)


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
