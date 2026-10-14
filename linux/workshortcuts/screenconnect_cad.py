"""Press the Ctrl+Alt+Del button of the ScreenConnect Java viewer.

The viewer forwards every key to the remote computer, so Ctrl+Alt+Home does nothing there. Its
Ctrl+Alt+Del is a toolbar button and a menu item only. A small Java helper (``java/ScreenConnectCad.java``)
attaches to the viewer's process and presses that button. It needs a JDK (``javac``, ``jar``) once, to
build the helper, and ``java`` after that.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .paths import LINUX_ROOT

log = logging.getLogger(__name__)

SOURCE = LINUX_ROOT / "java" / "ScreenConnectCad.java"
CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "workshortcuts" / "screenconnect-cad"
JAR = CACHE_DIR / "ScreenConnectCad.jar"
_MANIFEST = "Agent-Class: ScreenConnectCad\n"
_TIMEOUT_S = 20


def viewer_pid(window_pid: int = 0) -> int:
    """The ScreenConnect viewer's process id: the window's own, else the only ScreenConnect java process."""
    if window_pid and _is_screenconnect_java(window_pid):
        return window_pid
    found = [pid for pid in _pids() if _is_screenconnect_java(pid)]
    return found[0] if len(found) == 1 else 0


def _pids() -> list[int]:
    return [int(entry.name) for entry in Path("/proc").iterdir() if entry.name.isdigit()]


def _is_screenconnect_java(pid: int) -> bool:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    text = raw.replace(b"\x00", b" ").decode("utf-8", "replace").casefold()
    return "java" in text and ("screenconnect" in text or "connectwise" in text)


def build_jar() -> Path | None:
    """Compile the helper into the cache, again only when the source is newer. None when it cannot be built."""
    if JAR.is_file() and JAR.stat().st_mtime >= SOURCE.stat().st_mtime:
        return JAR
    javac, jar = shutil.which("javac"), shutil.which("jar")
    if not javac or not jar:
        return None
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE_DIR) as work:
        manifest = Path(work) / "manifest.txt"
        manifest.write_text(_MANIFEST, encoding="utf-8")
        classes = Path(work) / "classes"
        classes.mkdir()
        steps = [
            [javac, "-d", str(classes), str(SOURCE)],
            [jar, "--create", "--file", str(Path(work) / JAR.name), "--manifest", str(manifest), "-C", str(classes), "."],
        ]
        for step in steps:
            done = subprocess.run(step, capture_output=True, text=True, timeout=120)
            if done.returncode:
                log.warning("Could not build the ScreenConnect helper: %s", done.stderr.strip()[:300])
                return None
        os.replace(Path(work) / JAR.name, JAR)
    return JAR


def press_ctrl_alt_del(window_pid: int = 0) -> tuple[bool, str]:
    """Press the viewer's Ctrl+Alt+Del button. Returns (done, a sentence for the user)."""
    pid = viewer_pid(window_pid)
    if not pid:
        return False, "Could not find the ScreenConnect viewer process."
    java = shutil.which("java")
    jar = build_jar() if java else None
    if not jar:
        return False, "Ctrl+Alt+Del needs Java and its JDK (javac) to be installed."
    with tempfile.TemporaryDirectory() as work:
        result_file = Path(work) / "result.txt"
        try:
            done = subprocess.run(
                [java, "-cp", str(jar), "ScreenConnectCad", str(pid), str(result_file)],
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_S,
            )
        except (OSError, subprocess.SubprocessError):
            log.exception("ScreenConnect helper did not run")
            return False, "Could not run the ScreenConnect helper. See the daemon log."
        result = result_file.read_text(encoding="utf-8").strip() if result_file.is_file() else ""
    if done.returncode or not result:
        log.warning("ScreenConnect helper failed (exit %s): %s", done.returncode, done.stderr.strip()[:300])
        return False, "Could not reach the ScreenConnect viewer. See the daemon log."
    if result.startswith("clicked"):
        return True, "Sent Ctrl+Alt+Del to the ScreenConnect session"
    log.warning("ScreenConnect helper: %s", result)
    return False, "The ScreenConnect viewer has no Ctrl+Alt+Del button or menu item to press."
