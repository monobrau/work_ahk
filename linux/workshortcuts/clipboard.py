"""Wayland clipboard helpers via wl-copy / wl-paste."""

from __future__ import annotations

import ctypes
import logging
import shutil
import subprocess
import sys
import time
from pathlib import Path

log = logging.getLogger(__name__)


def copy_text(text: str) -> None:
    if sys.platform == "win32":
        _win_set_text(text)
        return
    if not shutil.which("wl-copy"):
        raise RuntimeError("wl-copy not found; install wl-clipboard")
    subprocess.run(
        ["wl-copy", "--type", "text/plain"],
        input=text.encode(),
        check=True,
        timeout=5,
    )


def clear_text() -> None:
    """Remove text from the clipboard. Used to drop a copied password after a short wait."""
    if sys.platform == "win32":
        _win_empty()
        return
    if shutil.which("wl-copy"):
        subprocess.run(["wl-copy", "--clear"], check=False, timeout=5)


def _win_clipboard():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.EmptyClipboard.restype = ctypes.c_int
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.restype = ctypes.c_int
    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    return user32, kernel32


def _win_open(user32) -> bool:
    for _ in range(10):
        if user32.OpenClipboard(0):
            return True
        time.sleep(0.02)  # Remote Desktop holds the clipboard for a moment while it syncs
    return False


def _win_set_text(text: str) -> None:
    user32, kernel32 = _win_clipboard()
    data = text.encode("utf-16-le") + b"\x00\x00"
    handle = kernel32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
    if not handle:
        raise OSError("Could not allocate clipboard text")
    locked = kernel32.GlobalLock(handle)
    if not locked:
        kernel32.GlobalFree(handle)
        raise OSError("Could not lock clipboard text")
    ctypes.memmove(locked, data, len(data))
    kernel32.GlobalUnlock(handle)
    if not _win_open(user32):
        kernel32.GlobalFree(handle)
        raise OSError("Could not open the clipboard")
    try:
        if not user32.EmptyClipboard() or not user32.SetClipboardData(13, handle):  # CF_UNICODETEXT
            kernel32.GlobalFree(handle)
            raise OSError("Could not set the clipboard")
    finally:
        user32.CloseClipboard()


def _win_empty() -> None:
    user32, _kernel32 = _win_clipboard()
    if not _win_open(user32):
        raise OSError("Could not open the clipboard")
    try:
        user32.EmptyClipboard()
    finally:
        user32.CloseClipboard()


def read_text() -> str:
    """The clipboard text, or "" when it holds none or no clipboard tool is installed."""
    if sys.platform == "win32":
        from .keeper_login import _read_tk_clipboard

        return _read_tk_clipboard()
    for command in (["wl-paste", "--no-newline", "--type", "text/plain"], ["xclip", "-selection", "clipboard", "-o"]):
        if not shutil.which(command[0]):
            continue
        try:
            result = subprocess.run(command, capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0:
            return result.stdout.decode(errors="replace")
    return ""


def copy_image_file(path: Path) -> None:
    if not shutil.which("wl-copy"):
        raise RuntimeError("wl-copy not found; install wl-clipboard")
    mime = "image/png"
    suffix = path.suffix.lower()
    if suffix in {".jpg", ".jpeg"}:
        mime = "image/jpeg"
    elif suffix == ".gif":
        mime = "image/gif"
    elif suffix == ".webp":
        mime = "image/webp"
    data = path.read_bytes()
    subprocess.run(["wl-copy", "--type", mime], input=data, check=True)
    log.info("Copied image %s to clipboard (%s)", path, mime)
