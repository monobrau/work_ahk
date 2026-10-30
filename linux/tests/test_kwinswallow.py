import json
from unittest import mock

from workshortcuts import kwinswallow


def test_a_hotkey_becomes_a_kde_shortcut():
    assert kwinswallow.kde_sequence("ctrl+alt+shift+p") == "Ctrl+Alt+Shift+P"
    assert kwinswallow.kde_sequence("ctrl+alt+shift+space") == "Ctrl+Alt+Shift+Space"
    assert kwinswallow.kde_sequence("ctrl+shift+grave") == "Ctrl+Shift+`"
    assert kwinswallow.kde_sequence("p") is None
    assert kwinswallow.kde_sequence("ctrl+nope") is None


def test_sync_reloads_a_kwin_script_that_registers_exactly_these_shortcuts():
    calls: list[tuple] = []

    def kwin(method: str, *args: str) -> None:
        calls.append((method, args))

    _path().with_name("workshortcuts-swallow-owners.json").unlink(missing_ok=True)
    with mock.patch.object(kwinswallow, "active", True), \
            mock.patch.object(kwinswallow, "_kwin", kwin), \
            mock.patch.object(kwinswallow, "_script_path", lambda: _path()):
        kwinswallow.sync(["ctrl+alt+shift+p", "ctrl+shift+grave", "ctrl+alt+shift+space"])

    script = _path().read_text(encoding="utf-8")
    assert json.loads(script.split("=", 1)[1].split(";", 1)[0]) == [
        "Ctrl+Alt+Shift+P",
        "Ctrl+Alt+Shift+Space",
        "Ctrl+Shift+`",
    ]
    assert "registerShortcut('ws-' + shortcuts[i], 'Work Shortcuts', shortcuts[i]" in script
    assert calls == [
        ("unloadScript", (kwinswallow.PLUGIN,)),
        ("loadScript", (str(_path()), kwinswallow.PLUGIN)),
        ("start", ()),
    ]


def test_keeper_fill_keeps_its_shortcuts_when_work_shortcuts_restarts():
    import tempfile
    from pathlib import Path

    calls: list[tuple] = []
    scripts: list[str] = []
    path = Path(tempfile.mkdtemp()) / "swallow.js"

    def kwin(method: str, *args: str) -> None:
        calls.append((method, args))
        if method == "loadScript":
            scripts.append(path.read_text(encoding="utf-8"))

    state = path.with_name("workshortcuts-swallow-owners.json")
    state.write_text(json.dumps({"workshortcuts": ["Ctrl+Alt+Shift+V"]}) + "\n", encoding="utf-8")
    with mock.patch.object(kwinswallow, "active", True), \
            mock.patch.object(kwinswallow, "_kwin", kwin), \
            mock.patch.object(kwinswallow, "_script_path", lambda: path):
        kwinswallow.sync(["ctrl+alt+shift+p"], owner="keeper")
        kwinswallow.clear(owner="keeper")

    first = json.loads(scripts[0].split("=", 1)[1].split(";", 1)[0])
    assert first == ["Ctrl+Alt+Shift+P", "Ctrl+Alt+Shift+V"]
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved == {"workshortcuts": ["Ctrl+Alt+Shift+V"]}
    assert calls[-1] == ("start", ())


def test_sync_does_nothing_until_the_daemon_turns_it_on():
    with mock.patch.object(kwinswallow, "active", False), \
            mock.patch.object(kwinswallow, "_kwin") as kwin:
        kwinswallow.sync(["ctrl+alt+shift+p"])
    kwin.assert_not_called()


def test_activate_follows_the_desktop():
    with mock.patch.dict("os.environ", {"KDE_FULL_SESSION": "true", "HYPRLAND_INSTANCE_SIGNATURE": ""}, clear=True):
        kwinswallow.activate()
        assert kwinswallow.active is True
    with mock.patch.dict(
        "os.environ",
        {"KDE_FULL_SESSION": "true", "HYPRLAND_INSTANCE_SIGNATURE": "abc"},
        clear=True,
    ):
        kwinswallow.activate()
        assert kwinswallow.active is False
    kwinswallow.active = False


def _path():
    from pathlib import Path
    import tempfile

    return Path(tempfile.gettempdir()) / "workshortcuts-swallow-test.js"


def test_swallow_is_live_only_after_kwin_loads_the_script():
    kwinswallow._live.clear()
    with mock.patch.object(kwinswallow, "active", True), \
            mock.patch.object(kwinswallow, "_script_path", _path), \
            mock.patch.object(kwinswallow, "_kwin"):
        assert kwinswallow.live("keeper") is False
        kwinswallow.sync(["ctrl+alt+shift+p"], owner="keeper")
        assert kwinswallow.live("keeper") is True


def test_a_failed_kwin_swallow_is_not_live():
    kwinswallow._live.clear()
    with mock.patch.object(kwinswallow, "active", True), \
            mock.patch.object(kwinswallow, "_script_path", _path), \
            mock.patch.object(kwinswallow, "_kwin", side_effect=OSError("down")):
        kwinswallow.sync(["ctrl+alt+shift+p"], owner="keeper")
        assert kwinswallow.live("keeper") is False
