import ctypes

from workshortcuts import winplatform
from workshortcuts.winplatform import (
    KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE,
    VK_CONTROL,
    VK_RETURN,
    VK_SHIFT,
    VK_TAB,
    Input,
    ModifierState,
    WindowWatcher,
    WinTyper,
)


class _User32:
    """Stands in for user32 on a US keyboard: letters and digits are plain keys."""

    def __init__(self):
        self.events = []
        self.accept = None  # how many events SendInput reports as accepted
        self.pressed = set()
        self.caps = 0
        self.title = ""
        self.cls = ""
        self.pid = 0
        self.foreground = 0
        self.kernel32 = None

    def SendInput(self, count, array, size):
        assert size == ctypes.sizeof(Input)
        for index in range(count):
            event = array[index]
            self.events.append((event.ki.wVk, event.ki.wScan, event.ki.dwFlags))
        return count if self.accept is None else self.accept

    def MapVirtualKeyW(self, vk, kind):
        return vk + 100

    def VkKeyScanW(self, char):
        if char.isascii() and char.isalpha():
            return (0x100 if char.isupper() else 0) | ord(char.upper())
        if char == "@":
            return 0x100 | 0x32
        if char == "€":
            return 0x600 | 0x35  # needs AltGr
        return -1

    def GetKeyState(self, vk):
        return self.caps

    def GetAsyncKeyState(self, vk):
        return 0x8000 if vk in self.pressed else 0

    def GetForegroundWindow(self):
        return self.foreground

    def GetWindowTextLengthW(self, hwnd):
        return len(self.title)

    def GetWindowTextW(self, hwnd, buffer, size):
        buffer.value = self.title

    def GetClassNameW(self, hwnd, buffer, size):
        buffer.value = self.cls

    def GetWindowThreadProcessId(self, hwnd, ref):
        ref._obj.value = getattr(self, "pids", {}).get(hwnd, self.pid)


def _typer(user32=None):
    user32 = user32 or _User32()
    return WinTyper(user32, sleep=lambda s: None), user32


def test_input_structure_has_the_size_windows_expects():
    assert ctypes.sizeof(Input) == (40 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28)


def test_letters_are_real_key_presses_with_shift_around_capitals():
    typer, user32 = _typer()
    typer.type_secret("aB")
    keys = [(vk, flags & KEYEVENTF_KEYUP) for vk, _scan, flags in user32.events]
    assert keys == [
        (0x41, 0), (0x41, KEYEVENTF_KEYUP),
        (VK_SHIFT, 0), (0x42, 0), (0x42, KEYEVENTF_KEYUP), (VK_SHIFT, KEYEVENTF_KEYUP),
    ]
    assert all(scan for _vk, scan, _flags in user32.events)


def test_caps_lock_flips_which_letters_need_shift():
    typer, user32 = _typer()
    user32.caps = 1
    typer.type_secret("a")
    assert [vk for vk, _s, _f in user32.events] == [VK_SHIFT, 0x41, 0x41, VK_SHIFT]


def test_characters_off_the_layout_or_behind_altgr_are_sent_as_unicode():
    typer, user32 = _typer()
    typer.type_secret("€é")
    assert user32.events == [
        (0, 0x20AC, KEYEVENTF_UNICODE), (0, 0x20AC, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
        (0, 0xE9, KEYEVENTF_UNICODE), (0, 0xE9, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
    ]


def test_characters_outside_the_bmp_go_as_a_surrogate_pair_in_one_call():
    typer, user32 = _typer()
    typer.type_secret("\U0001F600")
    assert [scan for _vk, scan, _f in user32.events[::2]] == [0xD83D, 0xDE00]


def test_newline_and_tab_are_keys_and_named_keys_work():
    typer, user32 = _typer()
    typer.type_secret("\n\t")
    typer.tap_named("enter")
    assert [vk for vk, _s, f in user32.events if not f & KEYEVENTF_KEYUP] == [VK_RETURN, VK_TAB, VK_RETURN]


def test_a_combination_holds_the_modifiers_around_the_key_and_home_is_an_extended_key():
    typer, user32 = _typer()
    typer.tap_combo(["ctrl", "alt", "home"])
    keys = [(vk, flags) for vk, _scan, flags in user32.events]
    home = winplatform.VK_HOME
    extended = winplatform.KEYEVENTF_EXTENDEDKEY
    scan = winplatform.KEYEVENTF_SCANCODE
    assert keys == [
        (VK_CONTROL, scan), (winplatform.VK_MENU, scan),
        (home, extended | scan), (home, extended | scan | KEYEVENTF_KEYUP),
        (winplatform.VK_MENU, scan | KEYEVENTF_KEYUP), (VK_CONTROL, scan | KEYEVENTF_KEYUP),
    ]
    try:
        typer.tap_combo(["ctrl", "delete"])
    except ValueError:
        pass
    else:
        raise AssertionError("expected an unknown key to be refused")


def test_a_blocked_window_is_reported_instead_of_silently_losing_keys():
    typer, user32 = _typer()
    user32.accept = 0
    try:
        typer.type_secret("a")
    except OSError as exc:
        assert "administrator" in str(exc)
    else:
        raise AssertionError("expected OSError")


def test_only_modifiers_that_are_down_are_released():
    typer, user32 = _typer()
    user32.pressed = {VK_CONTROL}
    typer.release_modifiers()
    assert [(vk, f) for vk, _s, f in user32.events] == [
        (VK_CONTROL, winplatform.KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP)
    ]
    user32.events.clear()
    user32.pressed = set()
    typer.release_modifiers()
    assert user32.events == []


def test_modifier_state_follows_physical_keys():
    user32 = _User32()
    state = ModifierState(user32)
    assert state.modifiers_down() is False
    user32.pressed = {VK_SHIFT}
    assert state.modifiers_down() is True


class _Kernel32:
    def OpenProcess(self, access, inherit, pid):
        return 7 if pid == 4242 else 0

    def QueryFullProcessImageNameW(self, handle, flags, buffer, size):
        buffer.value = "C:\\Windows\\System32\\notepad.exe"
        return 1

    def CloseHandle(self, handle):
        self.closed = True


def test_window_info_reports_title_class_process_and_executable():
    user32 = _User32()
    user32.title, user32.cls, user32.pid, user32.foreground = "Untitled - Notepad", "Notepad", 4242, 99
    user32.kernel32 = _Kernel32()
    watcher = WindowWatcher(user32)
    info = watcher.info()
    assert (info.caption, info.resource_class, info.resource_name, info.pid) == (
        "Untitled - Notepad", "Notepad", "notepad.exe", 4242,
    )


def test_our_own_windows_are_not_a_fill_target():
    user32 = _User32()
    user32.pid, user32.foreground = 555, 99
    watcher = WindowWatcher(user32)
    assert watcher.is_ours(99) is False
    watcher.own_pids.add(555)
    assert watcher.is_ours(99) is True
    assert watcher.is_ours(0) is False


def test_the_rdp_session_and_its_connection_bar_are_the_same_process():
    user32 = _User32()
    user32.pids = {10: 5, 11: 5, 12: 9}
    watcher = WindowWatcher(user32)
    assert watcher.same_process(10, 11) is True
    assert watcher.same_process(10, 12) is False
    assert watcher.same_process(0, 10) is False


def test_no_foreground_window_gives_empty_info():
    assert WindowWatcher(_User32()).info().caption == ""


def test_loading_the_real_user32_is_the_only_windows_only_step():
    assert callable(winplatform.load_user32)
