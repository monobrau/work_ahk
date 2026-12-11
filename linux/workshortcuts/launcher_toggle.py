"""Toggle SC Tool Launcher from Keeper Fill's tray (Windows and Linux).

Windows owns the picker in ScToolLauncher.ahk (Ctrl+Alt+Shift+S / its tray Open).
Linux owns the same chord in Work Shortcuts. This module is the bridge from the
Keeper Fill tray menu so both platforms can show or hide that window the same way.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger(__name__)

LAUNCHER_TITLE_PREFIX = "SC Tool Launcher"
_AHK_GUI_CLASS = "AutoHotkeyGUI"
_AHK_CLASS = "AutoHotkey"
_SW_HIDE = 0
_SW_SHOW = 5
_NOTIFY = Callable[[str, str], None]


def sc_tool_launcher_toggle_request() -> Path:
    """Touched by Keeper Fill so a running Work Shortcuts daemon toggles the picker."""
    from .paths import USER_DATA_DIR

    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime and sys.platform != "win32":
        return Path(runtime) / "sc-tool-launcher-toggle"
    return USER_DATA_DIR / "sc-tool-launcher-toggle"


def take_toggle_request(path: Path) -> bool:
    """True once, when Keeper Fill has asked Work Shortcuts to toggle the launcher."""
    if not path.is_file():
        return False
    try:
        path.unlink()
    except OSError:
        return False
    return True


def request_linux_toggle() -> Path:
    """Create the toggle request file Work Shortcuts watches."""
    path = sc_tool_launcher_toggle_request()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")
    return path


def launcher_script_path(configured: str = "") -> Path | None:
    """ScToolLauncher.ahk from the install, this checkout, or an explicit config path."""
    from .paths import REPO_ROOT, install_root

    candidates: list[Path] = []
    if configured:
        candidates.append(Path(configured))
    try:
        candidates.append(install_root() / "ScToolLauncher" / "ScToolLauncher.ahk")
    except OSError:
        pass
    candidates.append(REPO_ROOT / "ScToolLauncher" / "ScToolLauncher.ahk")
    candidates.append(REPO_ROOT.parent / "mytools" / "ScToolLauncher" / "ScToolLauncher.ahk")
    candidates.append(Path.home() / "git" / "mytools" / "ScToolLauncher" / "ScToolLauncher.ahk")
    for path in candidates:
        if path.is_file():
            return path
    return None


def find_autohotkey_v2() -> Path | None:
    """Same AutoHotkey v2 locations ScToolLauncher.cmd checks."""
    if sys.platform != "win32":
        return None
    local = Path(os.environ.get("LOCALAPPDATA") or "")
    program_files = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    program_files_x86 = Path(os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)")
    candidates = [
        program_files / "AutoHotkey" / "v2" / "AutoHotkey64.exe",
        program_files / "AutoHotkey" / "v2" / "AutoHotkey32.exe",
        program_files_x86 / "AutoHotkey" / "v2" / "AutoHotkey32.exe",
        local / "Programs" / "AutoHotkey" / "v2" / "AutoHotkey64.exe",
    ]
    for path in candidates:
        if path.is_file():
            return path
    found = shutil.which("AutoHotkey64.exe") or shutil.which("AutoHotkey.exe")
    return Path(found) if found else None


def toggle_sc_tool_launcher(notify: _NOTIFY | None = None) -> None:
    """Show or hide SC Tool Launcher. Matches Ctrl+Alt+Shift+S on each OS."""
    if sys.platform == "win32":
        toggle_windows(notify=notify)
    else:
        _toggle_linux(notify=notify)


def _toggle_linux(notify: _NOTIFY | None = None) -> None:
    request_linux_toggle()
    if _ensure_workshortcuts_running():
        return
    if notify:
        notify(
            "SC Tool Launcher",
            "Start Work Shortcuts, then try again from the tray menu.",
        )


def _ensure_workshortcuts_running() -> bool:
    """Best-effort start of the user service so it can take the toggle request."""
    if shutil.which("systemctl") is None:
        return False
    try:
        listed = subprocess.run(
            ["systemctl", "--user", "cat", "workshortcuts.service"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return False
    if listed.returncode != 0:
        return False
    try:
        subprocess.Popen(
            ["systemctl", "--user", "--no-block", "start", "workshortcuts.service"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return False
    return True


def watch_linux_toggle_requests(handler: Any, stop: threading.Event, interval_s: float = 0.4) -> None:
    """Poll the Keeper Fill request file and toggle through the Work Shortcuts handler."""
    path = sc_tool_launcher_toggle_request()
    while not stop.wait(interval_s):
        if not take_toggle_request(path):
            continue
        try:
            handler.toggle_sc_tool_launcher()
        except Exception:
            log.exception("SC Tool Launcher tray toggle failed")


_UNSET = object()


def toggle_windows(
    notify: _NOTIFY | None = None,
    user32: Any | None = None,
    windows: list[tuple[int, str, str]] | None = None,
    *,
    script: Path | None | object = _UNSET,
    ahk: Path | None | object = _UNSET,
    start: Callable[[Path, Path], None] | None = None,
) -> None:
    """Mirror ScToolLauncher.ahk ToggleGui, or start the script with /show when needed."""
    api = user32
    if api is None:
        try:
            from .winplatform import load_user32

            api = load_user32()
        except OSError as exc:
            if notify:
                notify("SC Tool Launcher", f"Could not talk to Windows ({exc}).")
            return
    gui = find_launcher_gui(api, windows)
    if gui:
        toggle_launcher_gui(api, gui)
        return
    script_path = launcher_script_path() if script is _UNSET else script  # type: ignore[assignment]
    ahk_path = find_autohotkey_v2() if ahk is _UNSET else ahk  # type: ignore[assignment]
    if script_path is None or ahk_path is None:
        if notify:
            missing = "ScToolLauncher.ahk" if script_path is None else "AutoHotkey v2"
            notify(
                "SC Tool Launcher",
                f"{missing} was not found. Install Work Shortcuts, or start ScToolLauncher.cmd once.",
            )
        return
    (start or start_launcher_shown)(ahk_path, script_path)  # type: ignore[arg-type]


def match_launcher_window(
    windows: list[tuple[int, str, str]],
    *,
    title_prefix: str = LAUNCHER_TITLE_PREFIX,
    class_name: str,
) -> int:
    """First HWND whose title and class match. ``windows`` is (hwnd, title, class)."""
    prefix = title_prefix.casefold()
    for hwnd, title, cls in windows:
        if cls == class_name and title.casefold().startswith(prefix):
            return int(hwnd)
    return 0


def list_top_level_windows(user32: Any) -> list[tuple[int, str, str]]:
    """Top-level windows as (hwnd, title, class). Hidden windows are included."""
    import ctypes
    from ctypes import wintypes

    windows: list[tuple[int, str, str]] = []
    CMPFUNC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _each(hwnd: int, _lparam: int) -> bool:
        cls_buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, cls_buf, 256)
        length = max(int(user32.GetWindowTextLengthW(hwnd)) + 1, 1)
        title_buf = ctypes.create_unicode_buffer(length)
        user32.GetWindowTextW(hwnd, title_buf, length)
        windows.append((int(hwnd), title_buf.value, cls_buf.value))
        return True

    user32.EnumWindows(CMPFUNC(_each), 0)
    return windows


def find_launcher_gui(user32: Any, windows: list[tuple[int, str, str]] | None = None) -> int:
    """HWND of the SC Tool Launcher picker window, or 0 when it is not open."""
    listed = windows if windows is not None else list_top_level_windows(user32)
    return match_launcher_window(listed, class_name=_AHK_GUI_CLASS)


def launcher_process_window(user32: Any, windows: list[tuple[int, str, str]] | None = None) -> int:
    """HWND of the AutoHotkey script window (present while the launcher is in the tray)."""
    listed = windows if windows is not None else list_top_level_windows(user32)
    return match_launcher_window(listed, class_name=_AHK_CLASS)


def toggle_launcher_gui(user32: Any, hwnd: int) -> None:
    """Same rules as ToggleGui: hide when active, otherwise show and activate."""
    visible = bool(user32.IsWindowVisible(hwnd))
    foreground = int(user32.GetForegroundWindow() or 0) == int(hwnd)
    if visible and foreground:
        user32.ShowWindow(hwnd, _SW_HIDE)
        return
    user32.ShowWindow(hwnd, _SW_SHOW)
    bring = getattr(user32, "BringWindowToTop", None)
    if bring:
        bring(hwnd)
    user32.SetForegroundWindow(hwnd)


def start_launcher_shown(ahk: Path, script: Path) -> None:
    """Cold-start ScToolLauncher.ahk with /show (or replace a tray-only instance via Force)."""
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen(
        [str(ahk), str(script), "/show"],
        cwd=str(script.parent.parent),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
        close_fds=True,
    )
