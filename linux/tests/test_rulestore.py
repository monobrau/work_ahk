import json
import os
import tempfile
from pathlib import Path
from unittest import mock

from workshortcuts.rulestore import RuleStore, active_trigger


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _store(root: Path) -> RuleStore:
    local = root / "local"
    return RuleStore(
        hotstrings_path=local / "hotstrings.json",
        hotkeys_path=local / "hotkeys.json",
        phrase_banks_path=local / "phrase_banks.json",
        defaults_dir=root / "repo",
    )


def _defaults(root: Path, hotkeys: list[dict], banks: dict | None = None) -> None:
    _write(root / "repo" / "hotkeys.json", {"hotkeys": hotkeys})
    _write(root / "repo" / "hotstrings.json", {"hotstrings": [{"id": "hi", "trigger": ":hi"}]})
    _write(root / "repo" / "phrase_banks.json", {"banks": banks or {"greet": ["Hello"]}})


def test_a_new_machine_starts_with_the_repo_defaults_in_its_own_files():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [{"id": "a", "combo": "ctrl+alt+a"}])
        store = _store(root)
        assert [r["id"] for r in store.hotkeys] == ["a"]
        assert [r["id"] for r in store.hotstrings] == ["hi"]
        assert store.phrase_banks == {"greet": ["Hello"]}
        assert (root / "local" / "hotkeys.json").exists()


def test_edits_go_to_this_machine_and_leave_the_repo_files_alone():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [{"id": "a", "combo": "ctrl+alt+a"}])
        repo_before = (root / "repo" / "hotkeys.json").read_text(encoding="utf-8")
        store = _store(root)
        store.upsert_hotkey({"id": "a", "combo": "ctrl+alt+z"})
        store.delete_hotstring("hi")
        assert (root / "repo" / "hotkeys.json").read_text(encoding="utf-8") == repo_before
        again = _store(root)
        assert again.get_hotkey("a")["combo"] == "ctrl+alt+z"
        assert again.hotstrings == []


def test_entries_added_to_the_repo_later_arrive_but_deleted_ones_stay_deleted():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [{"id": "a"}, {"id": "b"}], banks={"greet": ["Hello"]})
        store = _store(root)
        store.delete_hotkey("b")
        store.upsert_hotkey({"id": "a", "combo": "mine"})
        _defaults(root, [{"id": "a", "combo": "theirs"}, {"id": "b"}, {"id": "c"}], banks={"greet": ["Hi"], "bye": ["Bye"]})
        store.reload()
        assert [r["id"] for r in store.hotkeys] == ["a", "c"]
        assert store.get_hotkey("a")["combo"] == "mine"
        assert store.phrase_banks == {"greet": ["Hello"], "bye": ["Bye"]}


def test_a_rename_replaces_the_rule_in_place():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [{"id": "a"}])
        store = _store(root)
        store.upsert_hotstring({"id": "x", "trigger": ":x"})
        store.upsert_hotstring({"id": "hello", "trigger": ":hi"}, original_id="hi")
        assert [r["id"] for r in store.hotstrings] == ["hello", "x"]


def test_renaming_a_bank_updates_templates_ai_prompts_and_other_banks():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [], banks={"greet": ["Hello"], "both": ["{{random:greet}} there"]})
        store = _store(root)
        store.upsert_hotstring({"id": "hi", "trigger": ":hi", "template": "{{ random:greet }}!", "ai": {"user": "{{random:greet}}"}})
        assert store.rename_bank("greet", "hello") == 1
        assert store.get_hotstring("hi")["template"] == "{{random:hello}}!"
        assert store.get_hotstring("hi")["ai"]["user"] == "{{random:hello}}"
        assert store.phrase_banks == {"hello": ["Hello"], "both": ["{{random:hello}} there"]}


def test_a_custom_trigger_character_replaces_only_a_leading_colon():
    assert active_trigger(":soc", ";") == ";soc"
    assert active_trigger("@iso", ";") == "@iso"
    assert active_trigger("ntpconfig", ";") == "ntpconfig"
    assert active_trigger(":soc", ":") == ":soc"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [{"id": "a"}])
        store = _store(root)
        store.hotstrings = [
            {"id": "hi", "trigger": ":hi", "enabled": True},
            {"id": "iso", "trigger": "@iso", "enabled": True},
            {"id": "again", "trigger": ":hi", "enabled": True},
        ]
        with mock.patch.object(store, "_trigger_symbol", return_value=";"):
            assert store.trigger_map() == {";hi": "hi", "@iso": "iso"}


def test_a_paste_hotkey_still_on_v_moves_to_space_and_a_custom_combo_stays():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        old = {
            "id": "keeper_paste",
            "combo": "ctrl+alt+shift+v",
            "description": "Keeper: type the text in the fill panel's paste box",
        }
        _defaults(root, [old])
        store = _store(root)
        store.upsert_hotkey({"id": "keeper_custom", "combo": "ctrl+alt+shift+v", "description": "mine"})
        _defaults(root, [
            {
                "id": "keeper_paste",
                "combo": "ctrl+alt+shift+space",
                "description": "Keeper: type the clipboard, or the fill panel's paste box text when Use box is ticked",
            },
            {"id": "virustotal", "combo": "ctrl+alt+shift+v", "description": "VirusTotal lookup"},
        ])
        store.reload()
        paste = store.get_hotkey("keeper_paste")
        assert paste["combo"] == "ctrl+alt+shift+space"
        assert "clipboard" in paste["description"]
        assert store.get_hotkey("virustotal")["combo"] == "ctrl+alt+shift+v"
        assert store.get_hotkey("keeper_custom")["combo"] == "ctrl+alt+shift+v"


def test_a_paste_hotkey_the_user_moved_off_v_stays_where_they_put_it():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [{"id": "keeper_paste", "combo": "ctrl+alt+shift+v", "description": "old"}])
        store = _store(root)
        store.upsert_hotkey({"id": "keeper_paste", "combo": "ctrl+shift+p", "description": "mine"})
        _defaults(root, [{"id": "keeper_paste", "combo": "ctrl+alt+shift+space", "description": "new"}])
        store.reload()
        assert store.get_hotkey("keeper_paste")["combo"] == "ctrl+shift+p"
        assert store.get_hotkey("keeper_paste")["description"] == "mine"


def test_a_pull_that_changes_the_defaults_is_picked_up_by_the_poller():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _defaults(root, [{"id": "a"}])
        store = _store(root)
        _defaults(root, [{"id": "a"}, {"id": "new"}])
        repo_file = root / "repo" / "hotkeys.json"
        stamp = repo_file.stat().st_mtime + 5
        os.utime(repo_file, (stamp, stamp))
        assert store.poll()
        assert [r["id"] for r in store.hotkeys] == ["a", "new"]
