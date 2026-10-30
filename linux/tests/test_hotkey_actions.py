import json
import re

from workshortcuts.handlers import RuleHandler
from workshortcuts.paths import LINUX_ROOT, REPO_ROOT


def _actions() -> list[str]:
    data = json.loads((LINUX_ROOT / "data" / "hotkeys.json").read_text(encoding="utf-8"))
    return [hotkey["action"] for hotkey in data["hotkeys"]]


def test_every_hotkey_action_has_a_handler():
    missing = [action for action in _actions() if not hasattr(RuleHandler, f"_hk_{action}")]
    assert not missing, missing


def test_every_hotkey_action_can_be_picked_in_the_gui():
    html = (LINUX_ROOT / "gui" / "static" / "index.html").read_text(encoding="utf-8")
    offered = set(re.findall(r'<option value="([a-z_]+)">', html))
    missing = [action for action in _actions() if action not in offered]
    assert not missing, missing


def test_keeper_chords_match_between_windows_and_linux():
    keeper = (REPO_ROOT / "keeper.ahk").read_text(encoding="utf-8")
    windows = {f"ctrl+alt+shift+{key.lower()}" for key in re.findall(r'Hotkey\("\^!\+([^"]+)"', keeper)}
    from workshortcuts.keeper_hotkeys import KEEPER_HOTKEYS

    linux = {str(rule["combo"]) for rule in KEEPER_HOTKEYS}
    assert windows == linux


def test_keeper_chords_are_not_work_shortcut_hotkeys():
    assert not [action for action in _actions() if action.startswith("keeper_")]
    html = (LINUX_ROOT / "gui" / "static" / "index.html").read_text(encoding="utf-8")
    assert "keeper_" not in html
    windows = (REPO_ROOT / "main.ahk").read_text(encoding="utf-8")
    assert "keeper_fill.ahk" not in windows
    keeper = (REPO_ROOT / "keeper.ahk").read_text(encoding="utf-8")
    assert "^!+k" in keeper and "KeeperFill.Command" in keeper


def test_a_hotkey_that_types_text_can_be_added_and_edited():
    html = (LINUX_ROOT / "gui" / "static" / "index.html").read_text(encoding="utf-8")
    assert 'value="paste_text"' in html
    assert 'name="template"' in html
    editor = (LINUX_ROOT / "gui" / "static" / "app.js").read_text(encoding="utf-8")
    assert "hkPersisted" in editor
    windows = (REPO_ROOT / "lib" / "hotkeys.ahk").read_text(encoding="utf-8")
    assert 'action = "paste_text"' in windows
