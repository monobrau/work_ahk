"""Shortcuts brought over from the andrew profile."""

import json

from workshortcuts.conflicts import check_trigger_overlaps
from workshortcuts.handlers import RuleHandler
from workshortcuts.paths import DATA_DIR


def _load(name: str, key: str):
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))[key]


def _hotstrings() -> dict[str, dict]:
    return {rule["id"]: rule for rule in _load("hotstrings.json", "hotstrings")}


def test_profile_notes_are_in_the_default_hotstrings():
    rules = _hotstrings()
    expect = {
        "wlhash": ("I whitelisted this hash for this device.", ":wlhash"),
        "review": ("Reviewed ticket notes and activity.", ":review"),
        "chkdsk": ("0 bad sectors", ":chkdsk"),
        "sfc": ("sfc /scannow", ":sysfile"),
        "malw": ("block list", ":malw"),
        "vpn": ("logged in through VPN", ":vpn"),
        "mfa": ("Multi-Factor Authentication (MFA)", ":mfa"),
        "csemail": ("Connect Secure Vulnerability Agents", ":csemail"),
        "sentoff": ("restart their computer", ":sentoff"),
        "block": ("blocked this program on this device", ":block"),
        "wolon": ("Server came back online", ":wolon"),
        "woloff": ("did not come back online", ":woloff"),
    }
    for rule_id, (snippet, trigger) in expect.items():
        rule = rules[rule_id]
        assert rule["trigger"] == trigger
        assert snippet in rule["template"]
        assert rule.get("enabled", True)

    cfc = rules["cfc"]
    assert cfc["trigger"] == ":cfc"
    assert cfc["type"] == "action"
    assert cfc["action"] == "client_facing_prompt"


def test_new_triggers_do_not_hide_each_other_or_existing_ones():
    issues = check_trigger_overlaps(_load("hotstrings.json", "hotstrings"))
    blocked = [issue for issue in issues if "never runs" in issue["message"]]
    assert blocked == []


def test_profile_hotkeys_are_in_the_default_list():
    hotkeys = {rule["id"]: rule for rule in _load("hotkeys.json", "hotkeys")}
    assert hotkeys["virustotal"]["combo"] == "ctrl+alt+shift+v"
    assert hotkeys["virustotal"]["action"] == "open_virustotal"
    assert hotkeys["vuln_followup"]["combo"] == "ctrl+alt+shift+z"
    assert hotkeys["vuln_followup"]["action"] == "vuln_followup_email"


class _Config:
    def get(self, section: str, key: str, default: str = "") -> str:
        return default


class _Injector:
    def __init__(self) -> None:
        self.texts: list[str] = []
        self.combos: list[list[str]] = []

    def paste_text(self, text: str) -> None:
        self.texts.append(text)

    def tap_combo(self, names: list[str]) -> None:
        self.combos.append(list(names))


def test_client_facing_prompt_types_the_line_then_shift_enter():
    injector = _Injector()
    handler = RuleHandler(_Config(), None, injector, None, None)  # type: ignore[arg-type]
    handler._handle_action({"action": "client_facing_prompt"})
    assert injector.texts == ["Give me a client facing communication:"]
    assert injector.combos == [["shift", "enter"]]


def test_virustotal_opens_the_hash_on_the_clipboard(monkeypatch):
    opened: list[str] = []
    handler = RuleHandler(_Config(), None, None, None, None)  # type: ignore[arg-type]
    monkeypatch.setattr("workshortcuts.handlers.read_clipboard_text", lambda: " abC123 ")
    monkeypatch.setattr(handler, "_open_url", opened.append)
    handler._hk_open_virustotal()
    assert opened == ["https://www.virustotal.com/gui/file/abC123"]


def test_virustotal_warns_when_the_clipboard_is_empty(monkeypatch):
    opened: list[str] = []
    messages: list[str] = []

    class _Dialogs:
        def message(self, title: str, text: str, kind: str = "") -> None:
            messages.append(text)

    handler = RuleHandler(_Config(), None, None, _Dialogs(), None)  # type: ignore[arg-type]
    monkeypatch.setattr("workshortcuts.handlers.read_clipboard_text", lambda: "  ")
    monkeypatch.setattr(handler, "_open_url", opened.append)
    handler._hk_open_virustotal()
    assert opened == []
    assert messages and "Clipboard is empty" in messages[0]


def test_vuln_followup_email_includes_the_reports_hours_and_sender():
    from workshortcuts.vulnemail import build_vuln_followup

    mail = build_vuln_followup(
        client_name="Ada",
        greeting="Good morning",
        exec_summary="https://example.com/exec",
        internal_scan="",
        external_scan="https://example.com/ext",
        total_hours="6",
        sender="Ada Example",
        current_date="10/20/2026",
    )
    assert mail["subject"] == "Vulnerability Scan Follow-up - 10/20/2026"
    assert "Good morning Ada" in mail["html"]
    assert "https://example.com/exec" in mail["html"]
    assert "Internal Vulnerability Scan" not in mail["html"]
    assert "https://example.com/ext" in mail["html"]
    assert "starting labor at 6 hours" in mail["html"]
    assert "Ada Example" in mail["html"]
    assert "PCO (project change order)" in mail["html"]
