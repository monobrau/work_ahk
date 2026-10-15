"""Look for new commits on this checkout's upstream branch, and fast-forward to them on request.

Nothing here changes a file unless ``apply`` is called. Git never prompts: no terminal prompt, and
Git Credential Manager is told not to open a window (it would on every check otherwise).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .paths import REPO_ROOT

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_FETCH_TIMEOUT_S = 90
_PULL_TIMEOUT_S = 120


class UpdateError(Exception):
    """The message is safe to show the user."""


@dataclass(frozen=True)
class UpdateStatus:
    behind: int  # commits upstream that this checkout does not have
    ahead: int  # commits here that upstream does not have
    head: str  # upstream's newest commit
    subjects: tuple[str, ...]  # the newest few new commits, newest first


def _git(*args: str, timeout: int = 30) -> str:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO_ROOT), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            env=env,
            check=False,
            creationflags=_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise UpdateError("Git is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdateError("Git took too long to answer") from exc
    if done.returncode:
        detail = [line.strip() for line in (done.stderr or "").splitlines() if line.strip()]
        raise UpdateError(detail[-1][:200] if detail else f"git {args[0]} failed")
    return done.stdout.rstrip()  # not strip: git status starts its lines with a space


def available() -> bool:
    """True when this folder is a git checkout whose branch has an upstream, so there is something to check."""
    if not shutil.which("git") or not (REPO_ROOT / ".git").exists():
        return False
    try:
        _git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    except UpdateError:
        return False
    return True


def check() -> UpdateStatus:
    """Fetch, then compare with the upstream branch. Raises UpdateError (offline, no key, ...)."""
    _git("fetch", "--quiet", timeout=_FETCH_TIMEOUT_S)
    ahead, behind = (int(n) for n in _git("rev-list", "--left-right", "--count", "HEAD...@{u}").split())
    subjects = _git("log", "--format=%s", "-n", "5", "HEAD..@{u}").splitlines() if behind else []
    return UpdateStatus(behind, ahead, _git("rev-parse", "@{u}"), tuple(subjects))


def apply() -> list[str]:
    """Fast-forward to the upstream branch. Returns the files that changed. Raises UpdateError."""
    dirty = [line[3:] for line in _git("status", "--porcelain", "--untracked-files=no").splitlines()]
    if dirty:
        shown = ", ".join(dirty[:3]) + (f" and {len(dirty) - 3} more" if len(dirty) > 3 else "")
        raise UpdateError(f"Local changes are in the way ({shown}). Commit or stash them, then update.")
    before = _git("rev-parse", "HEAD")
    try:
        _git("pull", "--ff-only", "--quiet", timeout=_PULL_TIMEOUT_S)
    except UpdateError as exc:
        raise UpdateError(f"Could not update: {exc}") from exc
    after = _git("rev-parse", "HEAD")
    return _git("diff", "--name-only", before, after).splitlines() if before != after else []


def autohotkey_changed(files: list[str]) -> bool:
    return any(name.lower().endswith(".ahk") for name in files)


_WINDOWS_RESTART = (
    "import subprocess, sys, time\n"
    "pid, python, folder, ahk, script = sys.argv[1:6]\n"
    "time.sleep(1)\n"
    "subprocess.run(['taskkill', '/PID', pid, '/T', '/F'], capture_output=True)\n"
    "time.sleep(2)\n"
    "if ahk and script:\n"
    "    subprocess.Popen([ahk, '/restart', script], creationflags=0x08000008)\n"
    "else:\n"
    "    subprocess.Popen([python, '-m', 'workshortcuts.keeper_win'], cwd=folder, creationflags=0x08000008)\n"
)


def windows_shortcuts() -> tuple[str, str]:
    """AutoHotkey v2 and this repo's main script. ("", "") when either is not on this machine."""
    script = REPO_ROOT / "main.ahk"
    if sys.platform != "win32" or not script.is_file():
        return "", ""
    candidates = [Path(os.environ.get("LOCALAPPDATA") or "") / "Programs/AutoHotkey/v2/AutoHotkey64.exe"]
    program_files = os.environ.get("ProgramFiles")
    if program_files:
        candidates.append(Path(program_files) / "AutoHotkey/v2/AutoHotkey64.exe")
    for path in candidates:
        if path.is_file():
            return str(path), str(script)
    found = shutil.which("AutoHotkey64.exe")
    return (found, str(script)) if found else ("", "")


_WINDOWS_QUIT = (
    "import os, subprocess, sys, time\n"
    "pid, script = sys.argv[1:3]\n"
    "time.sleep(1)\n"
    "subprocess.run(['taskkill', '/PID', pid, '/T', '/F'], capture_output=True)\n"
    "parts = []\n"
    "if script:\n"
    "    safe = script.replace(chr(39), chr(39) + chr(39))\n"
    "    parts.append(\"$c.Contains('\" + safe + \"')\")\n"
    "parts.append(\"$c.Contains('gui\\\\launch.py')\")\n"
    "parts.append(\"$c.Contains('gui/launch.py')\")\n"
    "ps = (\"Get-CimInstance Win32_Process | Where-Object { $c = $_.CommandLine; \"\n"
    "\"$c -and $_.ProcessId -ne %d -and (\" % os.getpid() + \" -or \".join(parts) +\n"
    "\") } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }\")\n"
    "subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, creationflags=0x08000000)\n"
)


def windows_quit_command(daemon_pid: int, script: str = "") -> list[str]:
    """A detached helper that stops Keeper Fill, Work Shortcuts, and the hotstring editor.

    taskkill /T ends the daemon and the window and worker it started. The helper is not part of
    that tree, so it can then stop AutoHotkey and the editor. 0x08000000 hides the PowerShell window.
    """
    return [sys.executable, "-c", _WINDOWS_QUIT, str(daemon_pid), script]


def windows_restart_command(daemon_pid: int, folder: str, ahk: str = "", script: str = "") -> list[str]:
    """A throwaway helper that ends the Keeper Fill daemon, then starts it again.

    With ``ahk`` and ``script`` it restarts AutoHotkey instead, and that script starts the daemon,
    so the hotkeys and the service come back together. The helper is detached, so taskkill /T
    (the daemon's window and worker) does not kill it. 0x08000008 is DETACHED_PROCESS | CREATE_NO_WINDOW.
    """
    return [sys.executable, "-c", _WINDOWS_RESTART, str(daemon_pid), sys.executable, folder, ahk, script]
