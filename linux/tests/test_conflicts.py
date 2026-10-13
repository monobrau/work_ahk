from workshortcuts.conflicts import check_self_conflicts, check_trigger_overlaps, _norm_combo


def test_a_trigger_that_starts_with_another_is_flagged():
    hs = [{"id": "sf", "trigger": ":sf"}, {"id": "sfc", "trigger": ":sfc"}, {"id": "ty", "trigger": ":ty"}]
    builtins = [{"trigger": ":tyler", "file": "lib/x.ahk", "line": 3}, {"trigger": ":sf", "file": "lib/y.ahk", "line": 9}]
    messages = {(i["id"], i["message"]) for i in check_trigger_overlaps(hs, builtins)}
    assert ("sfc", "Typing ':sfc' fires ':sf' first (sf), so ':sfc' never runs") in messages
    assert ("ty", "':ty' fires before the AutoHotkey hotstring ':tyler' (lib/x.ahk:3) can be finished") in messages
    assert ("sf", "':sf' replaces the AutoHotkey hotstring in lib/y.ahk:9 on Windows") in messages


def test_duplicate_triggers():
    hs = [
        {"id": "a", "trigger": ":soc", "enabled": True},
        {"id": "b", "trigger": ":soc", "enabled": True},
    ]
    issues = check_self_conflicts(hs, [])
    assert any(i["severity"] == "error" for i in issues)


def test_duplicate_combos():
    hk = [
        {"id": "a", "combo": "ctrl+shift+s", "enabled": True},
        {"id": "b", "combo": "Ctrl + Shift + S", "enabled": True},
    ]
    issues = check_self_conflicts([], hk)
    assert any(i["severity"] == "error" for i in issues)


def test_norm_combo():
    assert _norm_combo("Ctrl+Shift+S") == "ctrl+shift+s"
    assert _norm_combo("ctrl+shift+`") == "ctrl+shift+grave"
