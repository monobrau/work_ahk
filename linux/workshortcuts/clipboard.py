"""Wayland clipboard helpers via wl-copy / wl-paste."""

from __future__ import annotations

import logging
import shutil
import subprocess
import sys
from pathlib import Path

log = logging.getLogger(__name__)


def copy_text(text: str) -> None:
    if not shutil.which("wl-copy"):
        raise RuntimeError("wl-copy not found; install wl-clipboard")
    subprocess.run(
        ["wl-copy", "--type", "text/plain"],
        input=text.encode(),
        check=True,
        timeout=5,
    )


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
