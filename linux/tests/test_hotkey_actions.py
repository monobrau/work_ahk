import json
import re

from workshortcuts.handlers import RuleHandler
from workshortcuts.paths import LINUX_ROOT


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
