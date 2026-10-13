"""Conflict detection for hotstrings/hotkeys vs self and KDE global shortcuts."""

from __future__ import annotations

import configparser
import re
from pathlib import Path
from typing import Any

KGLOBAL_PATH = Path.home() / ".config" / "kglobalshortcutsrc"
KHOTKEYS_PATH = Path.home() / ".config" / "khotkeysrc"


def _norm_combo(combo: str) -> str:
    parts = [p.strip().lower() for p in re.split(r"[+\s]+", combo.strip()) if p.strip()]
    # Canonical order: ctrl, alt, shift, meta, then key
    order = {"ctrl": 0, "control": 0, "alt": 1, "shift": 2, "meta": 3, "super": 3, "win": 3}
    mods = sorted([p for p in parts[:-1]], key=lambda p: order.get(p, 9))
    # Normalize synonyms
    norm_mods = []
    for m in mods:
        if m in {"ctrl", "control"}:
            norm_mods.append("ctrl")
        elif m in {"meta", "super", "win"}:
            norm_mods.append("meta")
        else:
            norm_mods.append(m)
    key = parts[-1] if parts else ""
    if key in {"`", "grave", "backtick"}:
        key = "grave"
    if key in {"?", "slash", "question"}:
        # KDE often uses slash; our help hotkey is ctrl+shift+/ which is slash
        if key == "?":
            key = "slash"
    return "+".join(norm_mods + ([key] if key else []))


def check_self_conflicts(
    hotstrings: list[dict[str, Any]],
    hotkeys: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    seen_triggers: dict[str, str] = {}
    for hs in hotstrings:
        if not hs.get("enabled", True):
            continue
        trig = hs.get("trigger", "")
        rid = hs.get("id", "?")
        if not trig:
            issues.append({"severity": "error", "kind": "hotstring", "id": rid, "message": "Missing trigger"})
            continue
        if trig in seen_triggers:
            issues.append({
                "severity": "error",
                "kind": "hotstring",
                "id": rid,
                "message": f"Duplicate trigger {trig!r} (also used by {seen_triggers[trig]})",
            })
        else:
            seen_triggers[trig] = rid

    seen_combos: dict[str, str] = {}
    for hk in hotkeys:
        if not hk.get("enabled", True):
            continue
        combo = _norm_combo(hk.get("combo", ""))
        rid = hk.get("id", "?")
        if not combo:
            issues.append({"severity": "error", "kind": "hotkey", "id": rid, "message": "Missing combo"})
            continue
        if combo in seen_combos:
            issues.append({
                "severity": "error",
                "kind": "hotkey",
                "id": rid,
                "message": f"Duplicate combo {combo!r} (also used by {seen_combos[combo]})",
            })
        else:
            seen_combos[combo] = rid
    return issues


def check_trigger_overlaps(
    hotstrings: list[dict[str, Any]],
    builtins: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Warnings for triggers that can never fire or that replace AutoHotkey code on Windows.

    Hotstrings fire as soon as the trigger is typed, so when one trigger starts with another
    (":sf" and ":sfc") the shorter one always fires first and the longer one never runs.
    """
    issues: list[dict[str, Any]] = []
    enabled = [(hs.get("trigger", ""), hs.get("id", "?")) for hs in hotstrings if hs.get("enabled", True) and hs.get("trigger")]
    code = [(b["trigger"], f"{b['file']}:{b['line']}") for b in builtins or []]
    for trig, rid in enabled:
        for other, where in enabled + code:
            if other != trig and trig.startswith(other):
                issues.append({
                    "severity": "warning",
                    "kind": "hotstring",
                    "id": rid,
                    "message": f"Typing {trig!r} fires {other!r} first ({where}), so {trig!r} never runs",
                })
        for other, where in code:
            if other == trig:
                issues.append({
                    "severity": "warning",
                    "kind": "hotstring",
                    "id": rid,
                    "message": f"{trig!r} replaces the AutoHotkey hotstring in {where} on Windows",
                })
    for other, where in code:
        for trig, rid in enabled:
            if trig != other and other.startswith(trig):
                issues.append({
                    "severity": "warning",
                    "kind": "hotstring",
                    "id": rid,
                    "message": f"{trig!r} fires before the AutoHotkey hotstring {other!r} ({where}) can be finished",
                })
    return issues


def _parse_kde_shortcuts(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    # KDE files can have unusual values; read leniently.
    try:
        parser.read(path, encoding="utf-8")
    except Exception:
        return []

    found: list[dict[str, str]] = []
    for section in parser.sections():
        for key, value in parser.items(section):
            # Values look like: action,shortcut,default — often comma-separated.
            # Shortcuts use forms like Ctrl+Shift+S or none
            parts = value.split(",")
            for part in parts:
                part = part.strip()
                if not part or part.lower() in {"none", "default", ""}:
                    continue
                if "+" in part or part.lower().startswith(("ctrl", "alt", "meta", "shift")):
                    found.append({
                        "source": path.name,
                        "component": section,
                        "action": key,
                        "combo": _norm_combo(part.replace("Control", "Ctrl")),
                        "raw": part,
                    })
    return found


def check_kde_conflicts(hotkeys: list[dict[str, Any]]) -> list[dict[str, Any]]:
    kde = _parse_kde_shortcuts(KGLOBAL_PATH) + _parse_kde_shortcuts(KHOTKEYS_PATH)
    by_combo: dict[str, list[dict[str, str]]] = {}
    for item in kde:
        by_combo.setdefault(item["combo"], []).append(item)

    issues: list[dict[str, Any]] = []
    for hk in hotkeys:
        if not hk.get("enabled", True):
            continue
        combo = _norm_combo(hk.get("combo", ""))
        if combo in by_combo:
            for hit in by_combo[combo]:
                issues.append({
                    "severity": "warning",
                    "kind": "hotkey",
                    "id": hk.get("id", "?"),
                    "message": (
                        f"Combo {combo!r} also bound in KDE "
                        f"[{hit['component']}] {hit['action']} ({hit['source']})"
                    ),
                    "kde": hit,
                })
    return issues


def check_all(
    hotstrings: list[dict[str, Any]],
    hotkeys: list[dict[str, Any]],
    builtins: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    self_issues = check_self_conflicts(hotstrings, hotkeys)
    kde_issues = check_kde_conflicts(hotkeys)
    overlap_issues = check_trigger_overlaps(hotstrings, builtins)
    return {
        "errors": [i for i in self_issues if i["severity"] == "error"],
        "warnings": [i for i in self_issues if i["severity"] == "warning"] + overlap_issues + kde_issues,
        "self": self_issues,
        "kde": kde_issues,
    }
