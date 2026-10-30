"""Shortcut profiles.

Chris is the shared catalog. Andrew is the work shortcuts from his script.
A copy is stored for this user and can be edited. The profile in use is
``profiles.json`` next to this machine's shortcut files.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .ahkimport import _norm_combo, _trigger_symbol, _unique_id, same_trigger
from .keeper_hotkeys import KEEPER_HOTKEYS
from .paths import DATA_DIR, USER_DATA_DIR

_SLUG = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,40}$")
_FILES = ("hotstrings.json", "hotkeys.json", "phrase_banks.json")


def _root(root: Path | None) -> Path:
    return root or USER_DATA_DIR


def _data(data_dir: Path | None) -> Path:
    return data_dir or DATA_DIR


def state_path(root: Path | None = None) -> Path:
    return _root(root) / "profiles.json"


def shipped_dir(name: str, data_dir: Path | None = None) -> Path | None:
    """The folder of shortcut files shipped for this name, if there is one."""
    base = _data(data_dir)
    if name == "chris":
        return base if (base / "hotstrings.json").is_file() else None
    folder = base / "profiles" / name
    if (folder / "hotstrings.json").is_file():
        return folder
    return None


def user_dir(name: str, root: Path | None = None) -> Path:
    """Where this user's editable copy lives. Chris stays in the original folder."""
    base = _root(root)
    if name == "chris":
        return base
    return base / "profiles" / name


def _read_state(root: Path | None) -> dict:
    path = state_path(root)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _known(name: str, root: Path | None, data_dir: Path | None) -> bool:
    if not _SLUG.match(name):
        return False
    if shipped_dir(name, data_dir) is not None:
        return True
    return (user_dir(name, root) / "hotstrings.json").is_file()


def active_name(root: Path | None = None, data_dir: Path | None = None) -> str:
    name = str(_read_state(root).get("active") or "chris")
    return name if _known(name, root, data_dir) else "chris"


def list_profiles(root: Path | None = None, data_dir: Path | None = None) -> list[dict]:
    names: list[str] = ["chris"]
    shipped_root = _data(data_dir) / "profiles"
    if shipped_root.is_dir():
        for folder in sorted(shipped_root.iterdir()):
            if folder.is_dir() and (folder / "hotstrings.json").is_file() and folder.name not in names:
                names.append(folder.name)
    user_root = _root(root) / "profiles"
    if user_root.is_dir():
        for folder in sorted(user_root.iterdir()):
            if (
                folder.is_dir()
                and _SLUG.match(folder.name)
                and (folder / "hotstrings.json").is_file()
                and folder.name not in names
            ):
                names.append(folder.name)
    current = active_name(root, data_dir)
    return [
        {
            "name": name,
            "builtin": shipped_dir(name, data_dir) is not None,
            "active": name == current,
        }
        for name in names
    ]


def _source_dir(name: str, root: Path | None, data_dir: Path | None) -> Path | None:
    edited = user_dir(name, root)
    if (edited / "hotstrings.json").is_file():
        return edited
    return shipped_dir(name, data_dir)


def ensure_user_copy(name: str, root: Path | None = None, data_dir: Path | None = None) -> Path:
    """Make sure the editable copy exists. Chris already lives in the user folder."""
    if not _SLUG.match(name):
        raise ValueError("Profile names use letters, digits, _ and -")
    dest = user_dir(name, root)
    if name == "chris" or (dest / "hotstrings.json").is_file():
        return dest
    src = shipped_dir(name, data_dir)
    if src is None:
        raise ValueError(f"No profile named {name}")
    dest.mkdir(parents=True, exist_ok=True)
    for filename in _FILES:
        source = src / filename
        if source.is_file() and not (dest / filename).exists():
            (dest / filename).write_bytes(source.read_bytes())
    return dest


def set_active(name: str, root: Path | None = None, data_dir: Path | None = None) -> str:
    ensure_user_copy(name, root, data_dir)
    path = state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"active": name}, indent=2) + "\n", encoding="utf-8")
    return name


def copy_profile(source: str, new_name: str, root: Path | None = None, data_dir: Path | None = None) -> str:
    """Copy a profile under a new name. The copy is this user's to edit."""
    if not _SLUG.match(source) or not _SLUG.match(new_name):
        raise ValueError("Profile names use letters, digits, _ and -")
    if new_name == source:
        raise ValueError("Choose a new name for the copy")
    if _known(new_name, root, data_dir):
        raise ValueError(f"A profile named {new_name} already exists")
    src = _source_dir(source, root, data_dir)
    if src is None or not (src / "hotstrings.json").is_file():
        raise ValueError(f"No profile named {source}")
    dest = user_dir(new_name, root)
    dest.mkdir(parents=True, exist_ok=True)
    for filename in _FILES:
        file = src / filename
        if file.is_file():
            (dest / filename).write_bytes(file.read_bytes())
    return new_name


def paths_for_active(root: Path | None = None, data_dir: Path | None = None) -> tuple[Path, Path, Path, Path, str]:
    """Hotstring, hotkey, and phrase-bank paths for the profile in use, plus its defaults folder."""
    name = active_name(root, data_dir)
    try:
        folder = ensure_user_copy(name, root, data_dir)
    except ValueError:
        name = "chris"
        folder = user_dir("chris", root)
    defaults = shipped_dir(name, data_dir) or _data(data_dir)
    return (
        folder / "hotstrings.json",
        folder / "hotkeys.json",
        folder / "phrase_banks.json",
        defaults,
        name,
    )


_KEEPER_COMBOS = {_norm_combo(str(row.get("combo") or "")) for row in KEEPER_HOTKEYS}
_PUBLIC = ("key", "kind", "source", "label", "original", "description")


def _read_catalog(path: Path, key: str, default: Any):
    if not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default
    value = data.get(key) if isinstance(data, dict) else None
    if isinstance(default, dict):
        return value if isinstance(value, dict) else {}
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def load_profile_rules(name: str, root: Path | None = None, data_dir: Path | None = None) -> tuple[list, list, dict]:
    folder = _source_dir(name, root, data_dir)
    if folder is None:
        return [], [], {}
    return (
        _read_catalog(folder / "hotstrings.json", "hotstrings", []),
        _read_catalog(folder / "hotkeys.json", "hotkeys", []),
        _read_catalog(folder / "phrase_banks.json", "banks", {}),
    )


def _symbol(hotstrings: list[dict]) -> str:
    return _trigger_symbol([str(rule.get("trigger") or "") for rule in hotstrings if isinstance(rule, dict)])


def _with_trigger(trigger: str, source_symbol: str, dest_symbol: str) -> str:
    """Store a shortcut with the profile that is receiving it.

    A leading colon stays a colon, so the config trigger still applies.
    Any other profile character is written in front of the abbreviation.
    A trigger that does not use the source profile's character is left as written.
    """
    if len(trigger) >= 2 and trigger[0] == source_symbol:
        body = trigger[1:]
        return (":" if dest_symbol == ":" else dest_symbol) + body
    return trigger


def _blurb(rule: dict) -> str:
    text = str(rule.get("description") or "").strip()
    if text:
        return text
    template = str(rule.get("template") or rule.get("action") or "").strip()
    line = template.split("\n", 1)[0]
    return line if len(line) <= 80 else line[:77] + "..."


def _ignore(source_symbol: str, dest_symbol: str) -> set[str]:
    return {":", source_symbol, dest_symbol}


def _plan(current_hs: list[dict], current_hk: list[dict], others: list[tuple]) -> tuple[str, list[dict]]:
    dest = _symbol(current_hs)
    have_triggers = [str(rule.get("trigger") or "") for rule in current_hs if isinstance(rule, dict)]
    have_combos = {_norm_combo(str(rule.get("combo") or "")) for rule in current_hk if isinstance(rule, dict)}
    have_combos.discard("")
    chosen: list[dict] = []
    seen_triggers: list[str] = []
    seen_combos: set[str] = set()
    used_keys: set[str] = set()
    for name, hotstrings, hotkeys, banks in others:
        source_symbol = _symbol(hotstrings if isinstance(hotstrings, list) else [])
        ignore = _ignore(source_symbol, dest)
        source_banks = banks if isinstance(banks, dict) else {}
        for rule in hotstrings if isinstance(hotstrings, list) else []:
            if not isinstance(rule, dict):
                continue
            trigger = str(rule.get("trigger") or "")
            if not trigger:
                continue
            label = _with_trigger(trigger, source_symbol, dest)
            if any(same_trigger(label, earlier, ignore) for earlier in have_triggers):
                continue
            if any(same_trigger(label, earlier, ignore) for earlier in seen_triggers):
                continue
            seen_triggers.append(label)
            chosen.append(_item(name, "hotstring", rule, label, trigger, source_banks, used_keys))
        for rule in hotkeys if isinstance(hotkeys, list) else []:
            if not isinstance(rule, dict):
                continue
            combo = _norm_combo(str(rule.get("combo") or ""))
            if not combo or combo in have_combos or combo in seen_combos or combo in _KEEPER_COMBOS:
                continue
            seen_combos.add(combo)
            chosen.append(_item(name, "hotkey", rule, combo, str(rule.get("combo") or ""), source_banks, used_keys))
    return dest, chosen


def _item(source: str, kind: str, rule: dict, label: str, original: str, banks: dict, used_keys: set[str]) -> dict:
    base = f"{source}:{kind}:{rule.get('id') or 'item'}"
    key = base
    n = 2
    while key in used_keys:
        key = f"{base}:{n}"
        n += 1
    used_keys.add(key)
    return {
        "key": key,
        "kind": kind,
        "source": source,
        "label": label,
        "original": original,
        "description": _blurb(rule),
        "_rule": rule,
        "_banks": banks,
    }


def shortcut_suggestions(current_hs: list[dict], current_hk: list[dict], others: list[tuple]) -> dict:
    """Shortcuts other profiles have that this one does not, written with this profile's trigger."""
    symbol, chosen = _plan(current_hs, current_hk, others)
    return {"symbol": symbol, "suggestions": [{field: row[field] for field in _PUBLIC} for row in chosen]}


def _other_catalogs(active: str, root: Path | None, data_dir: Path | None) -> list[tuple]:
    catalogs = []
    for row in list_profiles(root, data_dir):
        if row["name"] == active:
            continue
        catalogs.append((row["name"], *load_profile_rules(row["name"], root, data_dir)))
    return catalogs


def adopt_profile(
    current_hs: list[dict],
    current_hk: list[dict],
    current_banks: dict,
    keys: set[str] | None,
    root: Path | None = None,
    data_dir: Path | None = None,
    active: str | None = None,
) -> dict:
    name = active or active_name(root, data_dir)
    return adopt_shortcuts(current_hs, current_hk, current_banks, _other_catalogs(name, root, data_dir), keys)


def profile_suggestions(
    current_hs: list[dict],
    current_hk: list[dict],
    root: Path | None = None,
    data_dir: Path | None = None,
    active: str | None = None,
) -> dict:
    name = active or active_name(root, data_dir)
    return shortcut_suggestions(current_hs, current_hk, _other_catalogs(name, root, data_dir))


def _copy_banks(rule: dict, source_banks: dict, dest: dict) -> None:
    from .rulestore import bank_references, rule_texts

    for text in rule_texts(rule):
        for bank in bank_references(text):
            if bank in dest:
                continue
            phrases = source_banks.get(bank)
            if isinstance(phrases, list):
                dest[bank] = list(phrases)


def adopt_shortcuts(
    current_hs: list[dict],
    current_hk: list[dict],
    current_banks: dict,
    others: list[tuple],
    keys: set[str] | None,
) -> dict:
    """Add one, several, or all suggestions. ``keys`` None adds every suggestion.

    A shortcut that would land on a trigger or combo this profile already has is skipped.
    New abbreviations use this profile's trigger character. Missing phrase banks come along.
    """
    symbol, chosen = _plan(current_hs, current_hk, others)
    by_key = {row["key"]: row for row in chosen}
    if keys is None:
        picked = chosen
        missing: list[dict] = []
    else:
        picked = [row for row in chosen if row["key"] in keys]
        missing = [{"key": key, "reason": "already in this profile or it clashes with another shortcut"} for key in keys if key not in by_key]
    next_hs = [dict(rule) for rule in current_hs if isinstance(rule, dict)]
    next_hk = [dict(rule) for rule in current_hk if isinstance(rule, dict)]
    next_banks = {name: list(phrases) if isinstance(phrases, list) else phrases for name, phrases in current_banks.items()}
    used = {str(rule.get("id") or "") for rule in next_hs}
    used.update(str(rule.get("id") or "") for rule in next_hk)
    have_triggers = [str(rule.get("trigger") or "") for rule in next_hs]
    have_combos = {_norm_combo(str(rule.get("combo") or "")) for rule in next_hk}
    added: list[str] = []
    skipped = list(missing)
    for row in picked:
        rule = dict(row["_rule"])
        if row["kind"] == "hotstring":
            label = row["label"]
            if any(same_trigger(label, earlier, {":", symbol}) for earlier in have_triggers):
                skipped.append({"key": row["key"], "reason": "already in this profile"})
                continue
            rule["trigger"] = label
            rule["id"] = _unique_id(str(rule.get("id") or label), used)
            used.add(rule["id"])
            have_triggers.append(label)
            _copy_banks(rule, row["_banks"], next_banks)
            next_hs.append(rule)
        else:
            combo = row["label"]
            if combo in have_combos or combo in _KEEPER_COMBOS:
                skipped.append({"key": row["key"], "reason": "that key is already used"})
                continue
            rule["combo"] = combo
            rule["id"] = _unique_id(str(rule.get("id") or combo), used)
            used.add(rule["id"])
            have_combos.add(combo)
            next_hk.append(rule)
        added.append(row["key"])
    return {
        "symbol": symbol,
        "hotstrings": next_hs,
        "hotkeys": next_hk,
        "banks": next_banks,
        "added": added,
        "skipped": skipped,
    }
