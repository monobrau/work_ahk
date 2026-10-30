"""Windows side of Keeper Fill: typing, the focused window, and which keys are held.

Everything that touches the Windows API goes through the ``user32`` object given to the
classes here, so tests can use a stand-in. ``load_user32()`` is the only place that needs
Windows.

Characters that exist on the current keyboard layout are typed as real key presses, the
way a person would, because remote-desktop and Java clients (ScreenConnect) often ignore
synthetic Unicode input. Anything else falls back to Unicode input.
"""

from __future__ import annotations

import ctypes
import logging
import os
import time
from typing import Any

from .keeperfill import WindowInfo

log = logging.getLogger(__name__)

INPUT_KEYBOARD = 1
KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
KEYEVENTF_SCANCODE = 0x0008
MAPVK_VK_TO_VSC = 0

VK_BACK = 0x08
VK_TAB = 0x09
VK_RETURN = 0x0D
VK_SHIFT = 0x10
VK_CONTROL = 0x11
VK_MENU = 0x12
VK_CAPITAL = 0x14
VK_SPACE = 0x20
VK_HOME = 0x24
VK_LEFT, VK_UP, VK_RIGHT, VK_DOWN = 0x25, 0x26, 0x27, 0x28
VK_LWIN, VK_RWIN = 0x5B, 0x5C

NAMED_KEYS = {
    "enter": VK_RETURN,
    "tab": VK_TAB,
    "space": VK_SPACE,
    "left": VK_LEFT,
    "up": VK_UP,
    "right": VK_RIGHT,
    "down": VK_DOWN,
    "home": VK_HOME,
}
_EXTENDED = {VK_HOME, VK_LEFT, VK_UP, VK_RIGHT, VK_DOWN}
_MODIFIERS = (VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN)
_COMBO_MODIFIERS = {"ctrl": VK_CONTROL, "alt": VK_MENU, "shift": VK_SHIFT}

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SW_RESTORE = 9


class _KeybdInput(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.c_uint16),
        ("wScan", ctypes.c_uint16),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _MouseInput(ctypes.Structure):  # only here so the union has the size Windows expects
    _fields_ = [
        ("dx", ctypes.c_int32),
        ("dy", ctypes.c_int32),
        ("mouseData", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _InputUnion(ctypes.Union):
    _fields_ = [("ki", _KeybdInput), ("mi", _MouseInput)]


class Input(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", ctypes.c_uint32), ("u", _InputUnion)]


def key_event(vk: int = 0, scan: int = 0, flags: int = 0) -> Input:
    event = Input(type=INPUT_KEYBOARD)
    event.ki = _KeybdInput(wVk=vk, wScan=scan, dwFlags=flags, time=0, dwExtraInfo=0)
    return event


def load_user32() -> Any:
    """The real user32 with the argument types set, so 64-bit window handles are not cut short."""
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.IsIconic.argtypes = [wintypes.HWND]
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.BringWindowToTop.argtypes = [wintypes.HWND]
    user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
    user32.AttachThreadInput.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(Input), ctypes.c_int]
    user32.SendInput.restype = wintypes.UINT
    user32.VkKeyScanW.argtypes = [wintypes.WCHAR]
    user32.VkKeyScanW.restype = ctypes.c_short
    user32.MapVirtualKeyW.argtypes = [wintypes.UINT, wintypes.UINT]
    user32.MapVirtualKeyW.restype = wintypes.UINT
    user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
    user32.GetAsyncKeyState.restype = ctypes.c_short
    user32.GetKeyState.argtypes = [ctypes.c_int]
    user32.GetKeyState.restype = ctypes.c_short
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD
    user32.kernel32 = kernel32  # type: ignore[attr-defined]
    return user32


class WinTyper:
    """Types into the focused window. Same methods the Keeper service uses on Linux."""

    def __init__(self, user32: Any, delay_s: float = 0.035, sleep=time.sleep) -> None:
        self._u = user32
        self.delay_s = delay_s
        self._sleep = sleep

    def _send(self, *events: Input) -> None:
        array = (Input * len(events))(*events)
        sent = self._u.SendInput(len(events), array, ctypes.sizeof(Input))
        if sent != len(events):
            raise OSError(
                f"Windows accepted {sent} of {len(events)} key events "
                "(the focused window may be running as administrator)"
            )

    def _vk_down_up(self, vk: int) -> tuple[Input, Input]:
        scan = self._u.MapVirtualKeyW(vk, MAPVK_VK_TO_VSC)
        # The scan-code flag is what Remote Desktop forwards, including to the sign-in screen
        # drawn inside the session. A virtual key alone, or a Unicode event, is dropped there.
        flags = KEYEVENTF_SCANCODE
        if vk in _EXTENDED:
            flags |= KEYEVENTF_EXTENDEDKEY
        return key_event(vk, scan, flags), key_event(vk, scan, flags | KEYEVENTF_KEYUP)

    def tap_named(self, name: str) -> None:
        vk = NAMED_KEYS.get(name)
        if vk is None:
            raise ValueError(f"Unknown key name: {name}")
        down, up = self._vk_down_up(vk)
        self._send(down)
        self._send(up)
        self._sleep(self.delay_s)

    def tap_combo(self, names: list[str]) -> None:
        """Hold the modifiers (``ctrl``, ``alt``, ``shift``), tap the last key, then let go."""
        *mods, key = names
        if key not in NAMED_KEYS or any(name not in _COMBO_MODIFIERS for name in mods):
            raise ValueError(f"Unknown key combination: {'+'.join(names)}")
        held = [self._vk_down_up(_COMBO_MODIFIERS[name]) for name in mods]
        for down, _ in held:
            self._send(down)
            self._sleep(self.delay_s)
        self.tap_named(key)
        for _, up in reversed(held):
            self._send(up)
        self._sleep(self.delay_s)

    def unsupported(self, text: str) -> int:
        return 0  # anything not on the layout is sent as Unicode

    def type_secret(self, text: str) -> None:
        for char in text:
            self._type_char(char)
            self._sleep(self.delay_s)

    def _type_char(self, char: str) -> None:
        if char in "\r\n":
            self.tap_named("enter")
            return
        if char == "\t":
            self.tap_named("tab")
            return
        code = self._u.VkKeyScanW(char) if ord(char) <= 0xFFFF else -1
        vk, shift_state = code & 0xFF, (code >> 8) & 0xFF
        # Shift only (1) is a plain key press; Ctrl or Alt (AltGr) layers are typed as Unicode.
        if code == -1 or vk == 0xFF or shift_state & ~1:
            self._type_unicode(char)
            return
        shift = bool(shift_state & 1)
        if char.isalpha() and self._u.GetKeyState(VK_CAPITAL) & 1:
            shift = not shift  # Caps Lock flips letters
        down, up = self._vk_down_up(vk)
        events = [down, up]
        if shift:
            shift_down, shift_up = self._vk_down_up(VK_SHIFT)
            events = [shift_down, down, up, shift_up]
        self._send(*events)

    def _type_unicode(self, char: str) -> None:
        data = char.encode("utf-16-le")
        units = [int.from_bytes(data[i : i + 2], "little") for i in range(0, len(data), 2)]
        events: list[Input] = []
        for unit in units:
            events.append(key_event(0, unit, KEYEVENTF_UNICODE))
            events.append(key_event(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
        self._send(*events)

    def release_modifiers(self) -> None:
        """Key-up for the modifiers, in case the hotkey that started this is still held."""
        events = []
        for vk in _MODIFIERS:
            if self._u.GetAsyncKeyState(vk) & 0x8000:
                events.append(self._vk_down_up(vk)[1])
        if events:
            self._send(*events)


class ModifierState:
    """Which of Shift, Ctrl, Alt, Win are physically down."""

    def __init__(self, user32: Any) -> None:
        self._u = user32

    def modifiers_down(self) -> bool:
        return any(self._u.GetAsyncKeyState(vk) & 0x8000 for vk in _MODIFIERS)


class WindowWatcher:
    """The focused window, for matching records, the focus guard, and returning focus."""

    def __init__(self, user32: Any) -> None:
        self._u = user32
        self.own_pids: set[int] = {os.getpid()}

    def foreground(self) -> int:
        return int(self._u.GetForegroundWindow() or 0)

    def _pid(self, hwnd: int) -> int:
        pid = ctypes.c_uint32(0)
        self._u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return int(pid.value)

    def is_ours(self, hwnd: int) -> bool:
        return bool(hwnd) and self._pid(hwnd) in self.own_pids

    def info(self, hwnd: int | None = None) -> WindowInfo:
        hwnd = self.foreground() if hwnd is None else hwnd
        if not hwnd:
            return WindowInfo()
        length = self._u.GetWindowTextLengthW(hwnd)
        title = ctypes.create_unicode_buffer(length + 1)
        self._u.GetWindowTextW(hwnd, title, length + 1)
        cls = ctypes.create_unicode_buffer(256)
        self._u.GetClassNameW(hwnd, cls, 256)
        pid = self._pid(hwnd)
        return WindowInfo(
            caption=title.value,
            resource_class=cls.value,
            resource_name=self._exe_name(pid),
            pid=pid,
        )

    def _exe_name(self, pid: int) -> str:
        kernel32 = getattr(self._u, "kernel32", None)
        if kernel32 is None or not pid:
            return ""
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ""
        try:
            size = ctypes.c_uint32(1024)
            path = ctypes.create_unicode_buffer(size.value)
            if not kernel32.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(size)):
                return ""
            return os.path.basename(path.value.replace("\\", "/"))
        finally:
            kernel32.CloseHandle(handle)

    def same_process(self, left: int, right: int) -> bool:
        """True when both handles belong to one process. An RDP client uses several windows for one session."""
        if not left or not right:
            return False
        pid = self._pid(left)
        return bool(pid) and pid == self._pid(right)

    def activate(self, hwnd: int) -> None:
        if self._u.IsIconic(hwnd):
            self._u.ShowWindow(hwnd, _SW_RESTORE)
        # A background process cannot take the keyboard unless its thread is joined to the
        # foreground thread. That is what lets typing return to the Remote Desktop window.
        attach = getattr(self._u, "AttachThreadInput", None)
        current_thread = getattr(getattr(self._u, "kernel32", None), "GetCurrentThreadId", None)
        foreground = self.foreground()
        fg_thread = 0
        if foreground and attach:
            fg_thread = self._u.GetWindowThreadProcessId(foreground, ctypes.byref(ctypes.c_uint32()))
        this_thread = current_thread() if current_thread else 0
        attached = bool(
            attach and fg_thread and this_thread and fg_thread != this_thread and attach(this_thread, fg_thread, True)
        )
        try:
            bring = getattr(self._u, "BringWindowToTop", None)
            if bring:
                bring(hwnd)
            self._u.SetForegroundWindow(hwnd)
        finally:
            if attached:
                attach(this_thread, fg_thread, False)
