from workshortcuts.listener import hotkey_modifier_sets


def test_hotkey_mod_sets_match_full_chords_only():
    sets = hotkey_modifier_sets([
        "ctrl+shift+i",
        "ctrl+shift+s",
        "ctrl+alt+e",
        "ctrl+alt+shift+g",
    ])
    assert frozenset({"ctrl", "shift"}) in sets
    assert frozenset({"ctrl", "alt"}) in sets
    assert frozenset({"ctrl", "alt", "shift"}) in sets
    # Ctrl alone must not grab — that would steal copy/paste.
    assert frozenset({"ctrl"}) not in sets
    assert frozenset({"shift"}) not in sets


def test_hotkey_mod_sets_ignores_bare_keys():
    assert hotkey_modifier_sets(["i", "slash"]) == set()
