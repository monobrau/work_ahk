"""Load/save hotstrings, hotkeys, and phrase banks with mtime hot-reload."""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .paths import DATA_DIR, HOTKEYS_PATH, HOTSTRINGS_PATH, PHRASE_BANKS_PATH

log = logging.getLogger(__name__)

_FILES = (("hotstrings", "hotstrings.json"), ("hotkeys", "hotkeys.json"), ("banks", "phrase_banks.json"))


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


class RuleStore:
    def __init__(
        self,
        hotstrings_path: Path | None = None,
        hotkeys_path: Path | None = None,
        phrase_banks_path: Path | None = None,
        defaults_dir: Path | None = DATA_DIR,
    ) -> None:
        self.hotstrings_path = hotstrings_path or HOTSTRINGS_PATH
        self.hotkeys_path = hotkeys_path or HOTKEYS_PATH
        self.phrase_banks_path = phrase_banks_path or PHRASE_BANKS_PATH
        self.defaults_dir = defaults_dir
        self._watched = [self.hotstrings_path, self.hotkeys_path, self.phrase_banks_path]
        if defaults_dir is not None:
            self._watched += [defaults_dir / name for _, name in _FILES]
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
        copied once, so an entry changed or deleted on this machine is left that way."""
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
            if not new_ids:
                continue
            local_path = locals_by_key[key]
            items = _read_json(local_path, {}).get(key, type(defaults)())
            present = set(_entry_ids(items))
            for entry_id in new_ids:
                if entry_id in present:
                    continue
                if isinstance(items, dict):
                    items[entry_id] = defaults[entry_id]
                else:
                    items.append(next(r for r in defaults if isinstance(r, dict) and str(r.get("id")) == entry_id))
            _write_json(local_path, {key: items})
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

    def poll(self) -> bool:
        """Return True if files changed and were reloaded."""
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
        with self._lock:
            return [r for r in self.hotkeys if r.get("enabled", True)]

    def trigger_map(self) -> dict[str, str]:
        """trigger text -> rule id for enabled hotstrings."""
        return {
            r["trigger"]: r["id"]
            for r in self.enabled_hotstrings()
            if r.get("trigger") and r.get("id")
        }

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

    def upsert_hotstring(self, rule: dict[str, Any]) -> None:
        with self._lock:
            rules = list(self.hotstrings)
            for i, existing in enumerate(rules):
                if existing.get("id") == rule.get("id"):
                    rules[i] = rule
                    break
            else:
                rules.append(rule)
            self.save_hotstrings(rules)

    def delete_hotstring(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self.hotstrings)
            rules = [r for r in self.hotstrings if r.get("id") != rule_id]
            if len(rules) == before:
                return False
            self.save_hotstrings(rules)
            return True

    def upsert_hotkey(self, rule: dict[str, Any]) -> None:
        with self._lock:
            rules = list(self.hotkeys)
            for i, existing in enumerate(rules):
                if existing.get("id") == rule.get("id"):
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
