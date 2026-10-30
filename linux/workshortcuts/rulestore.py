"""Load/save hotstrings, hotkeys, and phrase banks with mtime hot-reload."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .paths import CONFIG_PATH, DATA_DIR, HOTKEYS_PATH, HOTSTRINGS_PATH, PHRASE_BANKS_PATH

log = logging.getLogger(__name__)

_FILES = (("hotstrings", "hotstrings.json"), ("hotkeys", "hotkeys.json"), ("banks", "phrase_banks.json"))
_BANK_REF = re.compile(r"\{\{\s*random:\s*([^{}\s]+)\s*\}\}")
# Combos this repo used to ship. A machine still on one has not picked its own key, so it follows
# the current default. Paste used to be V; V is VirusTotal now, and Space is the paste key.
_RETIRED_HOTKEY_COMBOS = {
    "keeper_paste": frozenset({"ctrl+alt+shift+v"}),
}


def trigger_symbol(raw: str) -> str:
    """The one character from [Hotstrings] trigger. Anything else stays a colon."""
    symbol = (raw or ":").strip()
    return symbol if len(symbol) == 1 else ":"


def active_trigger(trigger: str, symbol: str) -> str:
    """The saved trigger, with a leading colon swapped for [Hotstrings] trigger.

    @iso and ntpconfig do not start with a colon, so they stay as written. The same swap is what
    AutoHotkey does on Windows. Evdev and X11 both match the result.
    """
    if symbol != ":" and trigger.startswith(":"):
        return symbol + trigger[1:]
    return trigger


def bank_references(text: str) -> list[str]:
    """Phrase banks a template picks from with {{random:name}}, in order of first use."""
    return list(dict.fromkeys(_BANK_REF.findall(text or "")))


def rule_texts(rule: dict[str, Any]) -> list[str]:
    ai = rule.get("ai") or {}
    return [str(t) for t in (rule.get("template"), rule.get("fallback_template"), ai.get("system"), ai.get("user")) if t]


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    tmp.replace(path)


def _entry_ids(items: Any) -> list[str]:
    if isinstance(items, dict):
        return list(items)
    return [str(r["id"]) for r in items if isinstance(r, dict) and r.get("id")]


def _follow_retired_hotkey_combos(items: Any, defaults: Any) -> bool:
    """Point a hotkey still on a retired combo at the combo the repo ships now."""
    if not isinstance(items, list) or not isinstance(defaults, list):
        return False
    by_id = {str(rule.get("id")): rule for rule in defaults if isinstance(rule, dict) and rule.get("id")}
    changed = False
    for rule in items:
        if not isinstance(rule, dict):
            continue
        retired = _RETIRED_HOTKEY_COMBOS.get(str(rule.get("id", "")))
        current = by_id.get(str(rule.get("id", "")))
        if not retired or not current:
            continue
        combo = str(rule.get("combo", "")).strip().lower()
        new_combo = str(current.get("combo", "")).strip().lower()
        if combo not in retired or combo == new_combo:
            continue
        rule["combo"] = current.get("combo", rule.get("combo"))
        if current.get("description"):
            rule["description"] = current["description"]
        changed = True
    return changed


class RuleStore:
    def __init__(
        self,
        hotstrings_path: Path | None = None,
        hotkeys_path: Path | None = None,
        phrase_banks_path: Path | None = None,
        defaults_dir: Path | None = DATA_DIR,
    ) -> None:
        self._follows_profile = hotstrings_path is None and hotkeys_path is None and phrase_banks_path is None
        self._profile_name = ""
        if self._follows_profile:
            from .profiles import paths_for_active

            hotstrings_path, hotkeys_path, phrase_banks_path, defaults_dir, self._profile_name = paths_for_active()
        self.hotstrings_path = hotstrings_path or HOTSTRINGS_PATH
        self.hotkeys_path = hotkeys_path or HOTKEYS_PATH
        self.phrase_banks_path = phrase_banks_path or PHRASE_BANKS_PATH
        self.defaults_dir = defaults_dir
        self._watched = self._watch_list()
        self._lock = threading.RLock()
        self.hotstrings: list[dict[str, Any]] = []
        self.hotkeys: list[dict[str, Any]] = []
        self.phrase_banks: dict[str, list[str]] = {}
        self._mtimes: dict[Path, float] = {}
        self._on_reload: list[Callable[[], None]] = []
        self.reload()

    def on_reload(self, callback: Callable[[], None]) -> None:
        self._on_reload.append(callback)

    def _add_new_defaults(self) -> None:
        """Copy entries that are new in the repo's defaults into this machine's files. Each one is
        copied once, so an entry changed or deleted on this machine is left that way.

        A hotkey still sitting on a combo this repo no longer ships follows the current default.
        A combo the user changed is left alone.
        """
        if self.defaults_dir is None:
            return
        seen_path = self.hotstrings_path.parent / "defaults_seen.json"
        seen = _read_json(seen_path, {})
        locals_by_key = {"hotstrings": self.hotstrings_path, "hotkeys": self.hotkeys_path, "banks": self.phrase_banks_path}
        for key, name in _FILES:
            defaults = _read_json(self.defaults_dir / name, {}).get(key)
            if not defaults:
                continue
            known = set(seen.get(key, []))
            new_ids = [entry_id for entry_id in _entry_ids(defaults) if entry_id not in known]
            local_path = locals_by_key[key]
            items = _read_json(local_path, {}).get(key, type(defaults)())
            present = set(_entry_ids(items))
            added = False
            for entry_id in new_ids:
                if entry_id in present:
                    continue
                if isinstance(items, dict):
                    items[entry_id] = defaults[entry_id]
                else:
                    items.append(next(r for r in defaults if isinstance(r, dict) and str(r.get("id")) == entry_id))
                added = True
            retired = key == "hotkeys" and _follow_retired_hotkey_combos(items, defaults)
            if not added and not retired and not new_ids:
                continue
            if added or retired:
                _write_json(local_path, {key: items})
            if new_ids:
                seen[key] = sorted(known | set(new_ids))
                _write_json(seen_path, seen)

    def reload(self) -> None:
        with self._lock:
            self._add_new_defaults()
            hs = _read_json(self.hotstrings_path, {"hotstrings": []})
            hk = _read_json(self.hotkeys_path, {"hotkeys": []})
            pb = _read_json(self.phrase_banks_path, {"banks": {}})
            self.hotstrings = list(hs.get("hotstrings", []))
            self.hotkeys = list(hk.get("hotkeys", []))
            self.phrase_banks = dict(pb.get("banks", {}))
            self._mtimes = {path: self._mtime(path) for path in self._watched}
        log.info(
            "Loaded %d hotstrings, %d hotkeys, %d phrase banks",
            len(self.hotstrings),
            len(self.hotkeys),
            len(self.phrase_banks),
        )
        for cb in list(self._on_reload):
            try:
                cb()
            except Exception:
                log.exception("Reload callback failed")

    @staticmethod
    def _mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except FileNotFoundError:
            return 0.0

    def retarget(self, hotstrings_path: Path, hotkeys_path: Path, phrase_banks_path: Path, defaults_dir: Path | None, profile: str) -> None:
        """Load a different profile's files. The editor and the running shortcuts follow."""
        with self._lock:
            self.hotstrings_path = hotstrings_path
            self.hotkeys_path = hotkeys_path
            self.phrase_banks_path = phrase_banks_path
            self.defaults_dir = defaults_dir
            self._profile_name = profile
            self._watched = self._watch_list()
            self._mtimes = {}
        self.reload()

    def _watch_list(self) -> list[Path]:
        watched = [self.hotstrings_path, self.hotkeys_path, self.phrase_banks_path]
        if self._follows_profile:
            from .profiles import state_path

            watched.append(state_path())
            watched.append(CONFIG_PATH)  # a new trigger character takes effect without restarting
        if self.defaults_dir is not None:
            watched += [self.defaults_dir / name for _, name in _FILES]
        return watched

    def poll(self) -> bool:
        """Return True if files changed and were reloaded."""
        if self._follows_profile:
            from .profiles import active_name, paths_for_active

            name = active_name()
            if name != self._profile_name:
                self.retarget(*paths_for_active())
                return True
        changed = False
        for path in self._watched:
            if self._mtime(path) != self._mtimes.get(path, 0.0):
                changed = True
                break
        if changed:
            self.reload()
        return changed

    def start_poller(self, interval_s: float = 1.0, stop_event: threading.Event | None = None) -> threading.Thread:
        stop = stop_event or threading.Event()

        def loop() -> None:
            while not stop.is_set():
                try:
                    self.poll()
                except Exception:
                    log.exception("RuleStore poll failed")
                stop.wait(interval_s)

        t = threading.Thread(target=loop, name="rulestore-poller", daemon=True)
        t.start()
        return t

    def enabled_hotstrings(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r for r in self.hotstrings if r.get("enabled", True)]

    def enabled_hotkeys(self) -> list[dict[str, Any]]:
        from .keeper_hotkeys import is_keeper_action

        with self._lock:
            return [
                r for r in self.hotkeys
                if r.get("enabled", True) and not is_keeper_action(r.get("action"))
            ]

    def _trigger_symbol(self) -> str:
        try:
            from .config import Config

            raw = Config().get("Hotstrings", "trigger", ":")
        except OSError:
            return ":"
        return trigger_symbol(raw)

    def trigger_map(self) -> dict[str, str]:
        """What you type -> rule id. A leading colon follows [Hotstrings] trigger."""
        symbol = self._trigger_symbol()
        mapped: dict[str, str] = {}
        for rule in self.enabled_hotstrings():
            stored = str(rule.get("trigger") or "")
            rule_id = str(rule.get("id") or "")
            if not stored or not rule_id:
                continue
            active = active_trigger(stored, symbol)
            if active in mapped:
                log.warning(
                    "Hotstring %s not loaded: %r is the same as %s with trigger character %r",
                    rule_id,
                    active,
                    mapped[active],
                    symbol,
                )
                continue
            mapped[active] = rule_id
        return mapped

    def get_hotstring(self, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            for r in self.hotstrings:
                if r.get("id") == rule_id:
                    return dict(r)
        return None

    def get_hotkey(self, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            for r in self.hotkeys:
                if r.get("id") == rule_id:
                    return dict(r)
        return None

    def save_hotstrings(self, hotstrings: list[dict[str, Any]]) -> None:
        with self._lock:
            self.hotstrings = list(hotstrings)
            _write_json(self.hotstrings_path, {"hotstrings": self.hotstrings})
            self._mtimes[self.hotstrings_path] = self._mtime(self.hotstrings_path)

    def save_hotkeys(self, hotkeys: list[dict[str, Any]]) -> None:
        with self._lock:
            self.hotkeys = list(hotkeys)
            _write_json(self.hotkeys_path, {"hotkeys": self.hotkeys})
            self._mtimes[self.hotkeys_path] = self._mtime(self.hotkeys_path)

    def save_phrase_banks(self, banks: dict[str, list[str]]) -> None:
        with self._lock:
            self.phrase_banks = dict(banks)
            _write_json(self.phrase_banks_path, {"banks": self.phrase_banks})
            self._mtimes[self.phrase_banks_path] = self._mtime(self.phrase_banks_path)

    def upsert_hotstring(self, rule: dict[str, Any], original_id: str | None = None) -> None:
        """Save ``rule``. With ``original_id`` it replaces that rule in place, so a rename keeps no copy."""
        with self._lock:
            rules = list(self.hotstrings)
            match = original_id or rule.get("id")
            for i, existing in enumerate(rules):
                if existing.get("id") == match:
                    rules[i] = rule
                    break
            else:
                rules.append(rule)
            self.save_hotstrings(rules)

    def update_banks(self, banks: dict[str, list[str]]) -> None:
        with self._lock:
            merged = dict(self.phrase_banks)
            merged.update(banks)
            self.save_phrase_banks(merged)

    def rename_bank(self, old: str, new: str) -> int:
        """Rename a phrase bank and every {{random:old}} that uses it. Returns how many rules changed."""

        def swap(text: str) -> str:
            return _BANK_REF.sub(lambda m: "{{random:%s}}" % new if m.group(1) == old else m.group(0), text)

        with self._lock:
            banks = {(new if name == old else name): [swap(p) for p in phrases] for name, phrases in self.phrase_banks.items()}
            changed = 0
            rules = []
            for rule in self.hotstrings:
                if old not in {ref for text in rule_texts(rule) for ref in bank_references(text)}:
                    rules.append(rule)
                    continue
                rule = json.loads(json.dumps(rule))
                for key in ("template", "fallback_template"):
                    if rule.get(key):
                        rule[key] = swap(rule[key])
                for key in ("system", "user"):
                    if (rule.get("ai") or {}).get(key):
                        rule["ai"][key] = swap(rule["ai"][key])
                rules.append(rule)
                changed += 1
            self.save_phrase_banks(banks)
            self.save_hotstrings(rules)
            return changed

    def delete_bank(self, name: str) -> bool:
        with self._lock:
            if name not in self.phrase_banks:
                return False
            self.save_phrase_banks({k: v for k, v in self.phrase_banks.items() if k != name})
            return True

    def delete_hotstring(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self.hotstrings)
            rules = [r for r in self.hotstrings if r.get("id") != rule_id]
            if len(rules) == before:
                return False
            self.save_hotstrings(rules)
            return True

    def upsert_hotkey(self, rule: dict[str, Any], original_id: str | None = None) -> None:
        with self._lock:
            rules = list(self.hotkeys)
            match = original_id or rule.get("id")
            for i, existing in enumerate(rules):
                if existing.get("id") == match:
                    rules[i] = rule
                    break
            else:
                rules.append(rule)
            self.save_hotkeys(rules)

    def delete_hotkey(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self.hotkeys)
            rules = [r for r in self.hotkeys if r.get("id") != rule_id]
            if len(rules) == before:
                return False
            self.save_hotkeys(rules)
            return True


if __name__ == "__main__":
    # AutoHotkey runs this at startup so this machine's files exist and have the newest repo defaults.
    _store = RuleStore()
    print(f"{len(_store.hotstrings)} hotstrings, {len(_store.phrase_banks)} phrase banks in {_store.hotstrings_path.parent}")
