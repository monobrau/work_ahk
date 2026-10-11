from workshortcuts.conflicts import check_self_conflicts, _norm_combo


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
