from workshortcuts.ahkimport import apply_import, parse_script, same_trigger


def test_a_colon_trigger_and_another_prefix_are_the_same_hotstring():
    assert same_trigger(":sa", ";sa", {":", ";"})
    assert same_trigger(":sa", ":sa", {":"})
    assert same_trigger(":sa", "sa", {":"})
    assert not same_trigger(":sa", "save", {":"})
    assert not same_trigger("@iso", ":iso", {":"})
    assert same_trigger("@iso", "@iso", {":"})


def test_v1_and_v2_hotstrings_become_the_shared_list():
    script = """
; SOC authorized
:*::sa::Good morning
:*:btw::by the way
::note::
(
line one
line two
)
Hotstring(":*::st", "true positive")
Hotstring(":X:code", (*) => MsgBox("no"))
"""
    parsed = parse_script(script)
    by_trigger = {rule["trigger"]: rule for rule in parsed.hotstrings}
    assert by_trigger[":sa"]["template"] == "Good morning"
    assert by_trigger[":sa"]["description"] == "SOC authorized"
    assert by_trigger[":sa"]["output"] == "paste"
    assert by_trigger["btw"]["template"] == "by the way"
    assert by_trigger["note"]["template"] == "line one\nline two"
    assert by_trigger[":st"]["template"] == "true positive"
    assert any(item["source"] == "code" for item in parsed.skipped)


def test_a_script_that_uses_a_semicolon_is_stored_with_a_colon():
    script = ":*:;sa::hello\n:*:;st::there\n"
    parsed = parse_script(script)
    assert parsed.symbol == ";"
    assert [rule["trigger"] for rule in parsed.hotstrings] == [":sa", ":st"]


def test_at_iso_is_not_rewritten_when_the_script_uses_a_colon():
    script = ":*::sa::hello\n::@iso::ISO text\n::ntpconfig::ntp\n"
    parsed = parse_script(script)
    triggers = [rule["trigger"] for rule in parsed.hotstrings]
    assert triggers == [":sa", "@iso", "ntpconfig"]


def test_add_keeps_what_is_already_there_and_ignores_the_trigger_character():
    existing = [{"id": "sa", "trigger": ":sa", "template": "old"}]
    script = ":*:;sa::new text\n:*:;fresh::added\n"
    plan = apply_import(script, existing, [], "add")
    triggers = [rule["trigger"] for rule in plan["hotstrings"]]
    assert triggers == [":sa", ":fresh"]
    assert plan["hotstrings"][0]["template"] == "old"
    assert plan["added_hotstrings"] == [":fresh"]
    assert any(item["reason"] == "already in the list" for item in plan["skipped"])


def test_replace_uses_the_pasted_hotstrings_and_leaves_hotkeys_when_the_script_has_none():
    existing_hs = [{"id": "sa", "trigger": ":sa", "template": "old"}]
    existing_hk = [{"id": "help", "combo": "ctrl+shift+h", "action": "show_help"}]
    plan = apply_import("::btw::by the way\n", existing_hs, existing_hk, "replace")
    assert [rule["trigger"] for rule in plan["hotstrings"]] == ["btw"]
    assert plan["hotkeys"] == existing_hk
    assert plan["replaced_hotstrings"] is True
    assert plan["replaced_hotkeys"] is False


def test_hotkeys_that_type_text_become_paste_text_and_code_is_left_out():
    script = r"""
^!s::Send "hello"
^+!F1::SendText("later")
Hotkey("^!k", (*) => Send("keeper"))
^!x::ExitApp
"""
    parsed = parse_script(script)
    combos = {rule["combo"]: rule["template"] for rule in parsed.hotkeys}
    assert combos["ctrl+alt+s"] == "hello"
    assert combos["ctrl+alt+shift+f1"] == "later"
    assert combos["ctrl+alt+k"] == "keeper"
    assert all(rule["action"] == "paste_text" for rule in parsed.hotkeys)
    assert any(item["kind"] == "hotkey" and item["source"] == "^!x" for item in parsed.skipped)


def test_a_large_script_keeps_shortcuts_and_ignores_the_other_code():
    script = """
class Tools {
    static Ready() {
        return [System.Drawing.Image]::FromFile("a { b")
    }
}
/*
:*::hidden::do not import
*/
#HotIf WinActive("ahk_exe notepad.exe")
:*::sa::Good morning
#HotIf
F1::{
    MsgBox("brace { stays in the string")
    Send "not the only statement"
}
:*::later::found me
Hotstring(":*::split",
    "across lines")
^!n::Send hello from a key
^!x::ExitApp
MyFunc() {
    return 1
}
"""
    parsed = parse_script(script)
    triggers = {rule["trigger"]: rule for rule in parsed.hotstrings}
    assert "hidden" not in triggers
    assert triggers[":sa"]["template"] == "Good morning"
    assert triggers[":sa"]["description"].startswith("Only when WinActive")
    assert triggers[":later"]["template"] == "found me"
    assert triggers[":split"]["template"] == "across lines"
    assert parsed.hotkeys[0]["combo"] == "ctrl+alt+n"
    assert parsed.hotkeys[0]["template"] == "hello from a key"
    assert any(item["source"] == "^!x" for item in parsed.skipped)
    assert parsed.scanned_lines > 20
    plan = apply_import(script, [], [], "preview")
    assert ":later" in plan["added_hotstrings"]
    assert plan["scanned_lines"] == parsed.scanned_lines


def test_add_does_not_reuse_an_id_that_is_already_in_the_list():
    existing = [{"id": "fresh", "trigger": ":other", "template": "stay"}]
    plan = apply_import("::fresh::added\n", existing, [], "add")
    ids = [rule["id"] for rule in plan["hotstrings"]]
    assert ids == ["fresh", "fresh_2"]
