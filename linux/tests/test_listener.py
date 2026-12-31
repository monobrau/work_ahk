from evdev import InputEvent, ecodes

from workshortcuts.listener import EvdevListener, hotkey_modifier_sets


class _FakeStore:
    phrase_banks: dict = {}

    def trigger_map(self):
        return {}

    def enabled_hotkeys(self):
        return [{"id": "ip_lookup", "combo": "ctrl+shift+i", "enabled": True}]

    def on_reload(self, _cb):
        pass


class _FakeTemplates:
    def set_phrase_banks(self, _banks):
        pass


class _FakeInjector:
    def __init__(self):
        self.events: list = []

    def emit_key(self, code, value):
        self.events.append(("emit", code, value))

    def release_modifiers(self):
        self.events.append(("release_mods",))


class _FakeHandler:
    def __init__(self):
        self.injector = _FakeInjector()
        self.templates = _FakeTemplates()
        self.hotkeys: list[str] = []

    def handle_hotkey(self, rule_id):
        self.hotkeys.append(rule_id)

    def handle_hotstring(self, _rule_id, _trigger):
        pass


class _FakeDev:
    path = "/dev/input/fake"

    def __init__(self):
        self.grabbed = False

    def grab(self):
        self.grabbed = True

    def ungrab(self):
        self.grabbed = False


def _key(code: int, value: int) -> InputEvent:
    return InputEvent(0, 0, ecodes.EV_KEY, code, value)


def _listener() -> tuple[EvdevListener, _FakeHandler, _FakeDev]:
    handler = _FakeHandler()
    lst = EvdevListener(_FakeStore(), handler)
    lst._grab_hotkey_chords = True
    return lst, handler, _FakeDev()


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


def test_grab_disabled_by_default():
    lst, handler, dev = _listener()
    lst._grab_hotkey_chords = False
    lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1), dev)
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1), dev)
    assert not dev.grabbed
    assert ("release_mods",) not in handler.injector.events


def test_grab_releases_compositor_modifiers_and_replays_plain_keys():
    lst, handler, dev = _listener()
    lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1), dev)
    assert not dev.grabbed
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1), dev)
    assert dev.grabbed
    assert ("release_mods",) in handler.injector.events

    handler.injector.events.clear()
    lst._on_key(_key(ecodes.KEY_W, 1), dev)
    lst._on_key(_key(ecodes.KEY_R, 1), dev)
    assert ("emit", ecodes.KEY_W, 1) in handler.injector.events
    assert ("emit", ecodes.KEY_R, 1) in handler.injector.events


def test_the_launcher_chord_closes_it_while_a_prompt_is_open():
    from unittest import mock

    class _Store(_FakeStore):
        def enabled_hotkeys(self):
            return [
                {
                    "id": "sc_tool_launcher",
                    "combo": "ctrl+alt+shift+s",
                    "enabled": True,
                    "action": "open_sc_tool_launcher",
                }
            ]

    handler = _FakeHandler()
    lst = EvdevListener(_Store(), handler)
    lst._grab_hotkey_chords = True
    dev = _FakeDev()
    lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1), dev)
    lst._on_key(_key(ecodes.KEY_LEFTALT, 1), dev)
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1), dev)
    lst._handling = True
    handler.injector.events.clear()
    with mock.patch("workshortcuts.sclauncher.hide_open_launcher", return_value=True) as hide:
        lst._on_key(_key(ecodes.KEY_S, 1), dev)
    hide.assert_called_once()
    assert handler.hotkeys == []
    assert ("emit", ecodes.KEY_S, 1) not in handler.injector.events


def test_handling_still_replays_grabbed_keys():
    lst, handler, dev = _listener()
    lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1), dev)
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1), dev)
    lst._handling = True
    handler.injector.events.clear()
    lst._on_key(_key(ecodes.KEY_W, 1), dev)
    assert ("emit", ecodes.KEY_W, 1) in handler.injector.events


def test_hotkey_final_key_is_not_replayed():
    lst, handler, dev = _listener()
    lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1), dev)
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1), dev)
    handler.injector.events.clear()
    lst._on_key(_key(ecodes.KEY_I, 1), dev)
    assert ("emit", ecodes.KEY_I, 1) not in handler.injector.events


def test_ungrab_restores_still_held_ctrl():
    lst, handler, dev = _listener()
    lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1), dev)
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1), dev)
    handler.injector.events.clear()
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 0), dev)
    assert not dev.grabbed
    assert ("release_mods",) in handler.injector.events
    assert ("emit", ecodes.KEY_LEFTCTRL, 1) in handler.injector.events


class _Store(_FakeStore):
    def trigger_map(self):
        return {":ckr": "ckr"}


def _type_ckr(lst):
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1))
    lst._on_key(_key(ecodes.KEY_SEMICOLON, 1))
    lst._on_key(_key(ecodes.KEY_SEMICOLON, 0))
    lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 0))
    for code in (ecodes.KEY_C, ecodes.KEY_K, ecodes.KEY_R):
        lst._on_key(_key(code, 1))
        lst._on_key(_key(code, 0))


def _focused(resource_class):
    from unittest import mock

    from workshortcuts import listener
    from workshortcuts.keeperfill import WindowInfo

    return mock.patch.object(listener.tracker, "current", lambda: WindowInfo(resource_class=resource_class))


def test_hotstring_fires_in_normal_window():
    with _focused("org.kde.konsole"):
        lst = EvdevListener(_Store(), _FakeHandler())
        fired: list = []
        lst._dispatch = lambda fn: fired.append(fn)
        _type_ckr(lst)
    assert len(fired) == 1


def test_hotstring_and_hotkey_ignored_in_remmina():
    with _focused("org.remmina.Remmina"):
        lst = EvdevListener(_Store(), _FakeHandler())
        fired: list = []
        lst._dispatch = lambda fn: fired.append(fn)
        _type_ckr(lst)
        lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1))
        lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1))
        lst._on_key(_key(ecodes.KEY_I, 1))
    assert fired == []
    assert lst._buffer == "" and lst._pending is None


def test_keeper_hotkey_fires_in_remmina():
    from workshortcuts.keeper_hotkeys import KEEPER_HOTKEYS

    with _focused("org.remmina.Remmina"):
        lst = EvdevListener(_Store(), _FakeHandler(), hotkeys=KEEPER_HOTKEYS)
        fired: list = []
        lst._dispatch = lambda fn: fired.append(fn)
        lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1))
        lst._on_key(_key(ecodes.KEY_LEFTALT, 1))
        lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1))
        lst._on_key(_key(ecodes.KEY_M, 1))
    assert len(fired) == 1


def test_work_shortcuts_hotkey_still_ignored_in_remmina():
    with _focused("org.remmina.Remmina"):
        lst = EvdevListener(_Store(), _FakeHandler())
        fired: list = []
        lst._dispatch = lambda fn: fired.append(fn)
        lst._on_key(_key(ecodes.KEY_LEFTCTRL, 1))
        lst._on_key(_key(ecodes.KEY_LEFTSHIFT, 1))
        lst._on_key(_key(ecodes.KEY_I, 1))
    assert fired == []
