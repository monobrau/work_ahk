import json
import tempfile
from pathlib import Path
from unittest import mock

from workshortcuts import hyprswallow


def test_a_hotkey_becomes_a_hyprland_chord():
    assert hyprswallow.hypr_chord("ctrl+alt+shift+p") == "CTRL + ALT + SHIFT + P"
    assert hyprswallow.hypr_chord("ctrl+alt+shift+space") == "CTRL + ALT + SHIFT + SPACE"
    assert hyprswallow.hypr_chord("p") is None
    assert hyprswallow.hypr_chord("ctrl+nope") is None


def test_sync_replaces_the_previous_binds_and_remembers_them():
    state = Path(tempfile.mkdtemp()) / "binds"
    state.write_text("CTRL + ALT + SHIFT + K\n", encoding="utf-8")
    sent: list[str] = []

    def command(text: str, timeout: float = 1.0) -> str:
        sent.append(text)
        return "ok"

    with mock.patch.object(hyprswallow, "active", True), \
            mock.patch.object(hyprswallow, "_state_path", lambda: state), \
            mock.patch.object(hyprswallow, "_command", command):
        hyprswallow.sync(["ctrl+alt+shift+p", "ctrl+alt+shift+space"])

    script = sent[0].removeprefix("eval ")
    assert "hl.unbind('CTRL + ALT + SHIFT + K')" in script
    assert "hl.unbind('CTRL + ALT + SHIFT + P')" in script
    assert "hl.bind('CTRL + ALT + SHIFT + P', function() end, { dont_inhibit = true" in script
    assert "hl.bind('CTRL + ALT + SHIFT + SPACE', function() end, { dont_inhibit = true" in script
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["workshortcuts"] == [
        "CTRL + ALT + SHIFT + P",
        "CTRL + ALT + SHIFT + SPACE",
    ]


def test_keeper_fill_keeps_its_binds_when_work_shortcuts_restarts():
    state = Path(tempfile.mkdtemp()) / "binds"
    state.write_text(
        json.dumps({"workshortcuts": ["CTRL + ALT + SHIFT + V"]}) + "\n",
        encoding="utf-8",
    )
    sent: list[str] = []

    def command(text: str, timeout: float = 1.0) -> str:
        sent.append(text)
        return "ok"

    with mock.patch.object(hyprswallow, "active", True), \
            mock.patch.object(hyprswallow, "_state_path", lambda: state), \
            mock.patch.object(hyprswallow, "_command", command):
        hyprswallow.sync(["ctrl+alt+shift+p"], owner="keeper")
        hyprswallow.clear(owner="keeper")

    first = sent[0].removeprefix("eval ")
    assert "hl.bind('CTRL + ALT + SHIFT + P'" in first
    assert "hl.bind('CTRL + ALT + SHIFT + V'" in first
    second = sent[1].removeprefix("eval ")
    assert "hl.unbind('CTRL + ALT + SHIFT + P'" in second
    assert "hl.bind('CTRL + ALT + SHIFT + V'" in second
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved == {"workshortcuts": ["CTRL + ALT + SHIFT + V"]}


def test_sync_does_nothing_until_the_daemon_turns_it_on():
    with mock.patch.object(hyprswallow, "active", False), \
            mock.patch.object(hyprswallow, "_command") as command:
        hyprswallow.sync(["ctrl+alt+shift+p"])
    command.assert_not_called()


def test_swallow_is_live_only_after_hyprland_accepts_the_binds():
    hyprswallow._live.clear()
    state = Path(tempfile.mkdtemp()) / "binds"
    with mock.patch.object(hyprswallow, "active", True), \
            mock.patch.object(hyprswallow, "_state_path", lambda: state), \
            mock.patch.object(hyprswallow, "_command", lambda *args, **kwargs: "ok"):
        assert hyprswallow.live("keeper") is False
        hyprswallow.sync(["ctrl+alt+shift+p"], owner="keeper")
        assert hyprswallow.live("keeper") is True
    assert hyprswallow.live("keeper") is True


def test_a_failed_hyprland_swallow_is_not_live():
    hyprswallow._live.clear()
    with mock.patch.object(hyprswallow, "active", True), \
            mock.patch.object(hyprswallow, "_state_path", lambda: Path(tempfile.mkdtemp()) / "binds"), \
            mock.patch.object(hyprswallow, "_command", side_effect=OSError("down")):
        hyprswallow.sync(["ctrl+alt+shift+p"], owner="keeper")
        assert hyprswallow.live("keeper") is False
