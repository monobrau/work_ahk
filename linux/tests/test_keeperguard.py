from workshortcuts import keeperservice
from workshortcuts.keeperfill import Step, VaultRecord
from workshortcuts.keeperservice import KeeperService, _FocusGuard
from workshortcuts.keeperui import KeeperUI
from workshortcuts.textinject import TextInjector
from workshortcuts.x11inject import X11Injector


class _Config:
    def __init__(self, **values: int) -> None:
        self._values = values

    def get(self, section, key, default=""):
        return default

    def get_int(self, section, key, default=0):
        return self._values.get(key, default)


class _Typer:
    """Like the real typers, it cannot type non-ASCII characters."""

    def __init__(self) -> None:
        self.chunks: list[str] = []
        self.keys: list[str] = []

    def unsupported(self, text: str) -> int:
        return sum(1 for char in text if ord(char) > 126)

    def type_secret(self, text: str) -> None:
        self.chunks.append(text)

    def tap_named(self, name: str) -> None:
        self.keys.append(name)


def _service(typer: _Typer, reader, **config) -> tuple[KeeperService, list[str]]:
    service = KeeperService(_Config(**config))
    service._retarget = lambda handler: None
    service._open_typer = lambda handler: (typer, None, None)
    service._field_gap_s = lambda: 0
    service._focus_guard = lambda handler: _FocusGuard(reader)
    return service, []


def _run(service: KeeperService, steps: list[Step]) -> tuple[bool, list[str]]:
    sent: list[str] = []
    original = keeperservice._notify
    keeperservice._notify = lambda title, body: sent.append(body)
    try:
        return service._emit_steps(object(), steps), sent
    finally:
        keeperservice._notify = original


def test_typing_in_chunks_still_types_everything_in_order():
    typer = _Typer()
    service, _ = _service(typer, lambda: "A")
    typed, sent = _run(service, [Step("text", "ada"), Step("key", "tab"), Step("text", "S3cret-Pass-0123456789")])
    assert typed is True and sent == []
    assert "".join(typer.chunks) == "adaS3cret-Pass-0123456789"
    assert max(len(chunk) for chunk in typer.chunks) <= 6 and typer.keys == ["tab"]


def test_typing_stops_when_another_window_takes_focus():
    typer = _Typer()
    calls = {"n": 0}

    def focused() -> str:
        calls["n"] += 1
        return "A" if calls["n"] <= 4 else "B"  # baseline plus a few checks, then focus moves

    service, _ = _service(typer, focused)
    typed, sent = _run(service, [Step("text", "0123456789abcdefghij")])
    typed_so_far = "".join(typer.chunks)
    assert typed is False
    assert 0 < len(typed_so_far) < 20 and "0123456789abcdefghij".startswith(typed_so_far)
    assert len(sent) == 1 and "another window" in sent[0]
    assert "0123" not in sent[0]  # the notification never carries typed text


def test_a_delay_does_not_follow_focus_onto_a_new_window():
    typer = _Typer()
    state = {"window": "A"}
    service, _ = _service(typer, lambda: state["window"])
    original_sleep = keeperservice.time.sleep
    keeperservice.time.sleep = lambda seconds: state.update(window="B")
    try:
        typed, sent = _run(service, [Step("text", "user"), Step("delay", seconds=1), Step("text", "pass")])
    finally:
        keeperservice.time.sleep = original_sleep
    assert typed is False and "".join(typer.chunks) == "user"
    assert sent == ["Typing stopped because another window got focus. 4 of 8 characters were typed."]


def test_typing_does_not_start_when_focus_already_left_the_chord_window():
    typer = _Typer()
    service, _ = _service(typer, lambda: "B")
    service._focus_guard = lambda handler: _FocusGuard(lambda: "B", "A")
    typed, sent = _run(service, [Step("text", "secret")])
    assert typed is False and typer.chunks == []
    assert sent == ["Typing stopped because another window got focus. 0 of 6 characters were typed."]


def test_guard_ignores_a_window_it_cannot_read_and_can_be_turned_off():
    assert _FocusGuard(lambda: None).moved() is False
    assert _FocusGuard(lambda: 0).moved() is False
    service = KeeperService(_Config(focus_guard=0))
    assert service._focus_guard(object()).moved() is False


def test_unsupported_characters_refuse_the_whole_value_before_typing():
    typer = _Typer()
    service, _ = _service(typer, lambda: "A")
    typed, sent = _run(service, [Step("text", "user"), Step("key", "tab"), Step("text", "pässwörd")])
    assert typed is False and typer.chunks == [] and typer.keys == []
    assert len(sent) == 1 and "2 character" in sent[0]
    assert "ä" not in sent[0] and "ö" not in sent[0]


def test_uinput_reports_what_it_would_skip():
    injector = TextInjector()
    every_ascii = "".join(chr(code) for code in range(32, 127))
    assert injector.unsupported(every_ascii + "\n\t") == 0
    assert injector.unsupported("abc é€ £") == 3
    assert injector.unsupported("\r") == 0


class _FakeDisplay:
    """Keycode 38 types a/A, keycode 39 types only the shifted form of 'B'."""

    def keysym_to_keycode(self, keysym: int) -> int:
        return {ord("a"): 38, ord("A"): 38, ord("B"): 39}.get(keysym, 0)

    def keycode_to_keysym(self, keycode: int, index: int) -> int:
        table = {38: (ord("a"), ord("A")), 39: (ord("b"), ord("B"))}
        return table[keycode][index]


def test_x11_check_uses_the_same_rule_as_typing():
    injector = X11Injector(None)
    injector._ensure = lambda: _FakeDisplay()
    assert injector._resolve("a") == (38, False)
    assert injector._resolve("A") == (38, True)
    assert injector._resolve("B") == (39, True)
    assert injector._resolve("é") is None
    assert injector.unsupported("aAB\n\t\r") == 0
    assert injector.unsupported("aé€") == 2


def _record() -> VaultRecord:
    return VaultRecord("Abcdefghijklmnopqr1234", "Zoom", "ada", "hunter2-test", "", "", {}, [])


def test_idle_record_is_dropped_and_the_window_is_told():
    service = KeeperService(_Config())
    cleared: list[bool] = []
    service.on_forget = lambda: cleared.append(True)
    service._active = _record()
    service._touched = 1000.0
    assert service.expire_if_idle(now=1000.0 + 299) is False and service._active is not None
    assert service.expire_if_idle(now=1000.0 + 301) is True
    assert service._active is None and cleared == [True]
    assert service.expire_if_idle(now=99999.0) is False  # nothing left to drop


def test_idle_timeout_can_be_disabled_and_use_resets_the_clock():
    service = KeeperService(_Config(panel_idle_minutes=0))
    service._active = _record()
    service._touched = 0.0
    assert service.expire_if_idle(now=10**6) is False and service._active is not None

    service = KeeperService(_Config(panel_idle_minutes=1))
    service._active = _record()
    service._idle_thread = object()  # keep the background watcher out of this test
    service._touched = 0.0
    service._touch()
    assert service._touched > 0.0 and service.expire_if_idle() is False


def test_clear_panel_tells_the_window_to_empty_itself():
    ui = KeeperUI(KeeperService(_Config()), object(), None, None)
    sent: list[dict] = []
    ui._send = sent.append
    ui.panel_open = True
    ui.clear_panel()
    assert sent == [{"cmd": "clear"}] and ui.panel_open is False
