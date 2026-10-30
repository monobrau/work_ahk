"""FastAPI backend for the Work Shortcuts configuration GUI."""

from __future__ import annotations

import random
import re
import sys
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from workshortcuts import ai as ai_mod
from workshortcuts import conflicts
from workshortcuts.ahkbuiltins import builtin_hotstrings
from workshortcuts.config import Config
from workshortcuts.paths import CONFIG_PATH
from workshortcuts.ahkimport import apply_import
from workshortcuts.keeper_hotkeys import is_keeper_action
from workshortcuts.profiles import (
    active_name,
    adopt_profile,
    copy_profile,
    list_profiles,
    paths_for_active,
    profile_suggestions,
    set_active,
)
from workshortcuts.rulestore import RuleStore, bank_references, rule_texts
from workshortcuts.template import TemplateEngine, tidy

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="Work Shortcuts Config", version="2.1.0")
_store = RuleStore()
_config = Config()


_BANK_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
# Sample answers for the preview, matching what the Linux dialogs and AHK forms return.
_FORM_SAMPLES = {
    "scan": {
        "chkdsk_status": "CHKDSK Status: Passed",
        "sfc_status": "SFC /scannow Status: Passed",
        "dism_status": "DISM Status: Passed",
    },
    "schedule": {
        key: f"[{key}]"
        for key in ("urgency", "hours", "remote_onsite", "engineer", "participants", "confirm", "downtime", "todo")
    },
}


class HotstringPayload(BaseModel):
    rule: dict[str, Any]
    original_id: str | None = None
    banks: dict[str, list[str]] = Field(default_factory=dict)


class HotkeyPayload(BaseModel):
    rule: dict[str, Any]
    original_id: str | None = None


class PhraseBanksPayload(BaseModel):
    banks: dict[str, list[str]]


class BankRenamePayload(BaseModel):
    old: str
    new: str


class PreviewPayload(BaseModel):
    rule: dict[str, Any]
    banks: dict[str, list[str]] = Field(default_factory=dict)


def _check_banks(banks: dict[str, list[str]]) -> None:
    for name in banks:
        if not _BANK_NAME.match(name):
            raise HTTPException(400, f"Phrase bank name {name!r} may use only letters, digits, _ . -")


def _overlaps_for(rule_id: str, hotstrings: list[dict[str, Any]]) -> list[str]:
    return [i["message"] for i in conflicts.check_trigger_overlaps(hotstrings, builtin_hotstrings()) if i["id"] == rule_id]


def _sample_inputs(rule: dict[str, Any]) -> dict[str, str]:
    prompt = rule.get("prompt") or {}
    if prompt.get("form") in _FORM_SAMPLES:
        return dict(_FORM_SAMPLES[prompt["form"]])
    return {str(f.get("id")): f"[{f.get('label') or f.get('id')}]" for f in prompt.get("fields") or [] if f.get("id")}


class ConfigPayload(BaseModel):
    data: dict[str, dict[str, Any]]


class ApiKeyPayload(BaseModel):
    api_key: str = Field(default="", min_length=0)


class ImportPayload(BaseModel):
    text: str = ""
    mode: str


class ProfileSelect(BaseModel):
    name: str


class ProfileCopy(BaseModel):
    source: str
    name: str


class ProfileSuggestions(BaseModel):
    keys: list[str] = Field(default_factory=list)
    all: bool = False


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/config")
def get_config() -> dict[str, Any]:
    _config.reload()
    data = _config.as_dict()
    hotstrings = data.setdefault("Hotstrings", {})
    if not hotstrings.get("trigger"):
        hotstrings["trigger"] = ":"  # replaces a leading colon when typing; the Config tab edits this
    return {"path": str(CONFIG_PATH), "data": data}


@app.put("/api/config")
def put_config(payload: ConfigPayload) -> dict[str, str]:
    _config.replace_all(payload.data)
    return {"status": "saved"}


@app.get("/api/profiles")
def get_profiles() -> dict[str, Any]:
    return {"active": active_name(), "profiles": list_profiles()}


@app.post("/api/profiles/select")
def select_profile(payload: ProfileSelect) -> dict[str, str]:
    try:
        name = set_active(payload.name)
    except ValueError as err:
        raise HTTPException(400, str(err)) from err
    _store.retarget(*paths_for_active())
    return {"active": name}


@app.post("/api/profiles/copy")
def copy_profile_route(payload: ProfileCopy) -> dict[str, str]:
    try:
        name = copy_profile(payload.source, payload.name)
    except ValueError as err:
        raise HTTPException(400, str(err)) from err
    return {"name": name}


@app.get("/api/profiles/suggestions")
def get_profile_suggestions() -> dict[str, Any]:
    """Shortcuts other profiles have that the one in use does not."""
    _store.reload()
    return profile_suggestions(_store.hotstrings, _store.hotkeys)


@app.post("/api/profiles/suggestions")
def add_profile_suggestions(payload: ProfileSuggestions) -> dict[str, Any]:
    """Add one, several, or all of those shortcuts, using this profile's trigger character."""
    if not payload.all and not payload.keys:
        raise HTTPException(400, "Choose one or more shortcuts")
    _store.reload()
    result = adopt_profile(
        _store.hotstrings,
        _store.hotkeys,
        _store.phrase_banks,
        None if payload.all else set(payload.keys),
    )
    if result["hotstrings"] != _store.hotstrings:
        _store.save_hotstrings(result["hotstrings"])
    if result["hotkeys"] != _store.hotkeys:
        _store.save_hotkeys(result["hotkeys"])
    if result["banks"] != _store.phrase_banks:
        _store.save_phrase_banks(result["banks"])
    return {"added": result["added"], "skipped": result["skipped"]}


@app.post("/api/import")
def import_ahk(payload: ImportPayload) -> dict[str, Any]:
    """Paste an AutoHotkey script and add the new hotstrings, or replace a list the script contains."""
    if payload.mode not in {"preview", "add", "replace"}:
        raise HTTPException(400, "mode must be preview, add, or replace")
    _store.reload()
    try:
        plan = apply_import(payload.text, _store.hotstrings, _store.hotkeys, payload.mode)
    except ValueError as err:
        raise HTTPException(400, str(err)) from err
    report = conflicts.check_self_conflicts(plan["hotstrings"], plan["hotkeys"])
    errors = [item for item in report if item["severity"] == "error"]
    if errors and payload.mode != "preview":
        raise HTTPException(400, detail={"errors": errors})
    if payload.mode == "add" or payload.mode == "replace":
        if plan["replaced_hotstrings"] or plan["added_hotstrings"]:
            _store.save_hotstrings(plan["hotstrings"])
        if plan["replaced_hotkeys"] or plan["added_hotkeys"]:
            _store.save_hotkeys(plan["hotkeys"])
    summary = {key: plan[key] for key in (
        "symbol", "mode", "added_hotstrings", "added_hotkeys",
        "replaced_hotstrings", "replaced_hotkeys", "skipped", "scanned_lines",
    )}
    summary["errors"] = errors
    return summary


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
def upsert_hotstring(payload: HotstringPayload) -> dict[str, Any]:
    rule = payload.rule
    if not rule.get("id") or not rule.get("trigger"):
        raise HTTPException(400, "id and trigger are required")
    original = payload.original_id or rule["id"]
    if rule["id"] != original and _store.get_hotstring(rule["id"]):
        raise HTTPException(400, f"Another hotstring already has the ID {rule['id']!r}")
    _check_banks(payload.banks)
    tentative = [r for r in _store.hotstrings if r.get("id") not in {rule["id"], original}] + [rule]
    report = conflicts.check_self_conflicts(tentative, _store.hotkeys)
    errors = [i for i in report if i["severity"] == "error"]
    if errors:
        raise HTTPException(400, detail={"errors": errors})
    if payload.banks:
        _store.update_banks(payload.banks)
    _store.upsert_hotstring(rule, original_id=original)
    return {"status": "saved", "warnings": _overlaps_for(rule["id"], tentative)}


@app.post("/api/preview")
def preview(payload: PreviewPayload) -> dict[str, Any]:
    """Render a hotstring the way the daemon would, with sample answers for any form fields."""
    rule = payload.rule
    banks = {**_store.phrase_banks, **payload.banks}
    _config.reload()
    engine = TemplateEngine(_config, banks, random.Random())
    if rule.get("type") == "ai":
        template = rule.get("fallback_template") or rule.get("template") or ""
    else:
        template = rule.get("template") or ""
    text = tidy(engine.render(template, _sample_inputs(rule), {"clipboard": "[clipboard text]"}))
    missing = [name for text_ in rule_texts(rule) for name in bank_references(text_) if not banks.get(name)]
    return {
        "text": text,
        "missing_banks": list(dict.fromkeys(missing)),
        "warnings": _overlaps_for(str(rule.get("id")), [r for r in _store.hotstrings if r.get("id") != rule.get("id")] + [rule]),
    }


@app.get("/api/meta")
def meta() -> dict[str, Any]:
    _store.reload()
    _config.reload()
    return {
        "platform": sys.platform,
        "builtins": builtin_hotstrings(),
        "categories": sorted({str(r["category"]) for r in _store.hotstrings if r.get("category")}),
        "config_keys": {section: list(values) for section, values in _config.as_dict().items()},
        "forms": ["scan", "schedule"],
        "actions": ["fetch_ip", "client_facing_prompt"],
    }


@app.delete("/api/hotstrings/{rule_id}")
def delete_hotstring(rule_id: str) -> dict[str, str]:
    if not _store.delete_hotstring(rule_id):
        raise HTTPException(404, "not found")
    return {"status": "deleted"}


def _shortcut_hotkeys(hotkeys: list) -> list:
    """Keeper chords belong to Keeper Fill, even if an older copy of the file still has them."""
    return [hk for hk in hotkeys if isinstance(hk, dict) and not is_keeper_action(hk.get("action"))]


@app.get("/api/hotkeys")
def get_hotkeys() -> dict[str, Any]:
    _store.reload()
    return {"hotkeys": _shortcut_hotkeys(_store.hotkeys)}


@app.put("/api/hotkeys")
def put_hotkeys(payload: dict[str, Any]) -> dict[str, Any]:
    hotkeys = payload.get("hotkeys")
    if not isinstance(hotkeys, list):
        raise HTTPException(400, "hotkeys must be a list")
    hotkeys = _shortcut_hotkeys(hotkeys)
    report = conflicts.check_self_conflicts(_store.hotstrings, hotkeys)
    errors = [i for i in report if i["severity"] == "error"]
    if errors:
        raise HTTPException(400, detail={"errors": errors})
    _store.save_hotkeys(hotkeys)
    return {"status": "saved", "count": len(hotkeys)}


@app.post("/api/hotkeys")
def upsert_hotkey(payload: HotkeyPayload) -> dict[str, str]:
    rule = payload.rule
    if is_keeper_action(rule.get("action")):
        raise HTTPException(400, "Keeper Fill hotkeys belong to Keeper Fill, not Work Shortcuts")
    if not rule.get("id") or not rule.get("combo"):
        raise HTTPException(400, "id and combo are required")
    original = payload.original_id or rule["id"]
    if rule["id"] != original and _store.get_hotkey(rule["id"]):
        raise HTTPException(400, f"Another hotkey already has the ID {rule['id']!r}")
    tentative = [r for r in _store.hotkeys if r.get("id") not in {rule["id"], original}] + [rule]
    report = conflicts.check_self_conflicts(_store.hotstrings, tentative)
    errors = [i for i in report if i["severity"] == "error"]
    if errors:
        raise HTTPException(400, detail={"errors": errors})
    _store.upsert_hotkey(rule, original_id=original)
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
    _check_banks(payload.banks)
    _store.save_phrase_banks(payload.banks)
    return {"status": "saved"}


@app.post("/api/phrase-banks/rename")
def rename_phrase_bank(payload: BankRenamePayload) -> dict[str, Any]:
    _check_banks({payload.new: []})
    if payload.old not in _store.phrase_banks:
        raise HTTPException(404, "not found")
    if payload.new != payload.old and payload.new in _store.phrase_banks:
        raise HTTPException(400, f"A phrase bank named {payload.new!r} already exists")
    changed = _store.rename_bank(payload.old, payload.new)
    return {"status": "renamed", "hotstrings_updated": changed}


@app.delete("/api/phrase-banks/{name}")
def delete_phrase_bank(name: str) -> dict[str, str]:
    if not _store.delete_bank(name):
        raise HTTPException(404, "not found")
    return {"status": "deleted"}


@app.get("/api/conflicts")
def get_conflicts() -> dict[str, Any]:
    _store.reload()
    return conflicts.check_all(_store.hotstrings, _store.hotkeys, builtin_hotstrings())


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
