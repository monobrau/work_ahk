import json

import pytest

from workshortcuts.paths import DATA_DIR
from workshortcuts.profiles import (
    active_name,
    adopt_shortcuts,
    copy_profile,
    list_profiles,
    profile_suggestions,
    set_active,
    shortcut_suggestions,
)
from workshortcuts.rulestore import RuleStore


def _catalog(name: str, key: str):
    folder = DATA_DIR if name == "chris" else DATA_DIR / "profiles" / name
    return json.loads((folder / f"{key}.json").read_text(encoding="utf-8"))[key]


def test_andrews_profile_uses_his_triggers_and_leaves_out_the_mouse_tools():
    triggers = {rule["trigger"] for rule in _catalog("andrew", "hotstrings")}
    assert {"@soc", "@soct", "@wakeonlan", "@cfc", ":scan"} <= triggers
    combos = {rule["combo"] for rule in _catalog("andrew", "hotkeys")}
    assert "ctrl+alt+shift+v" in combos
    assert "ctrl+alt+shift+c" not in combos
    assert "ctrl+1" not in combos
    assert "ctrl+shift+z" not in combos


def test_a_copy_is_a_new_profile_and_use_selects_it(tmp_path):
    data = tmp_path / "data"
    (data / "profiles" / "andrew").mkdir(parents=True)
    for name in ("hotstrings.json", "hotkeys.json", "phrase_banks.json"):
        (data / name).write_text(json.dumps({name.split(".")[0]: [] if name != "phrase_banks.json" else {}}) + "\n", encoding="utf-8")
        (data / "profiles" / "andrew" / name).write_text(
            (DATA_DIR / "profiles" / "andrew" / name).read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    # phrase bank key in the tiny chris file is wrong; the copy only needs the file to exist
    (data / "phrase_banks.json").write_text('{"banks": {}}\n', encoding="utf-8")
    root = tmp_path / "user"
    assert active_name(root, data) == "chris"
    copy_profile("andrew", "casey", root, data)
    assert (root / "profiles" / "casey" / "hotstrings.json").is_file()
    names = {row["name"] for row in list_profiles(root, data)}
    assert {"chris", "andrew", "casey"} <= names
    assert set_active("casey", root, data) == "casey"
    assert active_name(root, data) == "casey"
    with pytest.raises(ValueError):
        copy_profile("andrew", "casey", root, data)
    with pytest.raises(ValueError):
        set_active("nobody", root, data)


def test_the_store_loads_the_profile_it_is_pointed_at(tmp_path):
    folder = tmp_path / "casey"
    folder.mkdir()
    (folder / "hotstrings.json").write_text(
        json.dumps({"hotstrings": [{"id": "hi", "trigger": "@hi", "enabled": True, "template": "Hi"}]}) + "\n",
        encoding="utf-8",
    )
    (folder / "hotkeys.json").write_text('{"hotkeys": []}\n', encoding="utf-8")
    (folder / "phrase_banks.json").write_text('{"banks": {}}\n', encoding="utf-8")
    store = RuleStore(tmp_path / "a.json", tmp_path / "b.json", tmp_path / "c.json", defaults_dir=None)
    store.retarget(folder / "hotstrings.json", folder / "hotkeys.json", folder / "phrase_banks.json", None, "casey")
    assert store.trigger_map() == {"@hi": "hi"}


def _hs(rule_id, trigger, template="text", **extra):
    rule = {"id": rule_id, "trigger": trigger, "enabled": True, "template": template, "description": extra.pop("description", trigger)}
    rule.update(extra)
    return rule


def _hk(rule_id, combo, action="open"):
    return {"id": rule_id, "combo": combo, "enabled": True, "action": action, "description": combo}


def test_suggestions_are_the_other_profiles_shortcuts_rewritten_to_this_character():
    current = [_hs("soc", ":soc"), _hs("hello", ":hello", description="hi")]
    andrew = [
        _hs("soc", "@soc", template="theirs"),
        _hs("wake", "@wakeonlan", template="wake {{random:wake_lines}}", description="Wake the NIC"),
        _hs("scan", ":scan", description="Disk scan"),
        _hs("iso", "@iso", description="ISO week"),
    ]
    casey = [_hs("wake", "@wakeonlan", template="dup"), _hs("extra", "@extra", description="Extra")]
    found = shortcut_suggestions(
        current,
        [_hk("save", "ctrl+shift+s")],
        [
            ("andrew", andrew, [
                _hk("save", "ctrl+shift+s"),
                _hk("vt", "ctrl+alt+shift+v", action="virustotal"),
                _hk("copy", "ctrl+alt+shift+c"),
            ], {"wake_lines": ["a"]}),
            ("casey", casey, [], {}),
        ],
    )
    by_label = {row["label"]: row for row in found["suggestions"]}
    assert ":soc" not in by_label
    assert by_label[":wakeonlan"]["source"] == "andrew"
    assert by_label[":wakeonlan"]["original"] == "@wakeonlan"
    assert ":scan" in by_label
    assert ":iso" in by_label
    assert ":extra" in by_label
    assert [row["label"] for row in found["suggestions"] if row["label"] == ":wakeonlan"] == [":wakeonlan"]
    combos = {row["label"] for row in found["suggestions"] if row["kind"] == "hotkey"}
    assert combos == {"ctrl+alt+shift+v"}
    assert found["symbol"] == ":"


def test_adding_one_several_or_all_uses_this_profiles_character_and_skips_clashes():
    current_hs = [_hs("hello", ":hello"), _hs("bye", ":taken", description="id is taken")]
    current_hk = [_hk("save", "ctrl+shift+s")]
    andrew = [
        _hs("bye", "@bye", template="see you {{random:bye}}", description="Goodbye"),
        _hs("later", "@later"),
        _hs("work", "@work"),
    ]
    casey = [_hs("later", ";later", template="other later"), _hs("extra", ";extra")]
    others = [
        ("andrew", andrew, [_hk("vt", "Ctrl+Alt+Shift+V"), _hk("save", "ctrl+shift+s")], {"bye": ["See you", "Talk soon"]}),
        ("casey", casey, [], {}),
    ]
    one = adopt_shortcuts(current_hs, current_hk, {}, others, {"andrew:hotstring:bye"})
    added = [rule for rule in one["hotstrings"] if rule["trigger"] != ":hello" and rule["trigger"] != ":taken"]
    assert [rule["trigger"] for rule in added] == [":bye"]
    assert added[0]["id"] == "bye_2"
    assert one["banks"]["bye"] == ["See you", "Talk soon"]
    assert one["added"] == ["andrew:hotstring:bye"]

    several = adopt_shortcuts(current_hs, current_hk, {"bye": ["already"]}, others, {"andrew:hotstring:bye", "casey:hotstring:extra"})
    triggers = [rule["trigger"] for rule in several["hotstrings"]]
    assert ":bye" in triggers and ":extra" in triggers
    assert several["banks"]["bye"] == ["already"]

    everything = adopt_shortcuts(current_hs, current_hk, {}, others, None)
    triggers = [rule["trigger"] for rule in everything["hotstrings"]]
    assert triggers.count(":later") == 1
    assert {":bye", ":later", ":work", ":extra"} <= set(triggers)
    assert [rule["combo"] for rule in everything["hotkeys"] if rule["id"] != "save"] == ["ctrl+alt+shift+v"]


def test_a_profile_that_stores_at_keeps_at_when_it_takes_a_colon_shortcut():
    current = [_hs("soc", "@soc"), _hs("ex", "@ex")]
    chris = [
        _hs("work", ":work", description="Work note"),
        _hs("scan", ":scan"),
        _hs("iso", "@iso", description="ISO"),
    ]
    found = shortcut_suggestions(current, [], [("chris", chris, [], {})])
    labels = {row["label"] for row in found["suggestions"]}
    assert labels == {"@work", "@scan", "@iso"}
    taken = adopt_shortcuts(current, [], {}, [("chris", chris, [], {})], {"chris:hotstring:work"})
    assert taken["hotstrings"][-1]["trigger"] == "@work"


def test_suggestions_read_the_other_profiles_files(tmp_path):
    data = tmp_path / "data"
    andrew = data / "profiles" / "andrew"
    andrew.mkdir(parents=True)
    (data / "hotstrings.json").write_text(json.dumps({"hotstrings": [_hs("soc", ":soc"), _hs("mine", ":mine")]}) + "\n", encoding="utf-8")
    (data / "hotkeys.json").write_text('{"hotkeys": []}\n', encoding="utf-8")
    (data / "phrase_banks.json").write_text('{"banks": {}}\n', encoding="utf-8")
    (andrew / "hotstrings.json").write_text(
        json.dumps({"hotstrings": [_hs("soc", "@soc"), _hs("wake", "@wakeonlan")]}) + "\n",
        encoding="utf-8",
    )
    (andrew / "hotkeys.json").write_text('{"hotkeys": []}\n', encoding="utf-8")
    (andrew / "phrase_banks.json").write_text('{"banks": {}}\n', encoding="utf-8")
    root = tmp_path / "user"
    found = profile_suggestions([_hs("soc", ":soc")], [], root=root, data_dir=data, active="chris")
    assert [row["label"] for row in found["suggestions"]] == [":wakeonlan"]
