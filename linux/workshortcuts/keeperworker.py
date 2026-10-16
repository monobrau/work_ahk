"""Daemon side of the long-lived Keeper session (``keeper_worker``)."""

from __future__ import annotations

import itertools
import json
import logging
import os
import queue
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from .keepervault import KeeperError, KeeperLoginRequired
from .paths import LINUX_ROOT

log = logging.getLogger(__name__)

_START_TIMEOUT_S = 120
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # no console window flashing up on Windows
_LOGIN_TIMEOUT_S = 600  # up to 300s for the token, then a few two-factor code prompts
NOTICE_PREFIX = "NOTICE\t"  # keeper_login's stderr lines meant for the user, not just the log


def _child_env(user: str = "", notices_on_stderr: bool = False) -> dict[str, str]:
    env = os.environ.copy()
    if notices_on_stderr:
        env["WORKSHORTCUTS_NOTICE_STDERR"] = "1"  # keeper_login reports prompts on stderr, not as desktop alerts
    root = str(LINUX_ROOT)
    env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    if user:
        env["WORKSHORTCUTS_KEEPER_USER"] = user
    if sys.platform == "win32":
        env["PYTHONUTF8"] = "1"  # pipes between our processes are UTF-8, not the console code page
    return env


def run_login(
    user: str = "",
    on_notice: Callable[[str, str], None] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    """Sign in to Keeper (opens the browser, reads the token). Returns (ok, message).

    ``on_notice(title, body)`` is called while the sign-in runs, for what the user has to do next.
    When it is given, prompts are reported to it instead of as desktop notifications. ``on_line``
    gets every other progress line the sign-in prints (never secrets).
    """
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "workshortcuts.keeper_login", *(["--user", user] if user else [])],
            cwd=str(LINUX_ROOT),
            env=_child_env(user, notices_on_stderr=on_notice is not None),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=_NO_WINDOW,
        )
    except OSError:
        return False, "Keeper sign-in did not finish."
    timer = threading.Timer(_LOGIN_TIMEOUT_S, proc.kill)
    timer.start()
    try:
        assert proc.stderr is not None and proc.stdout is not None
        for line in proc.stderr:
            line = line.rstrip("\n")
            if line.startswith(NOTICE_PREFIX):
                title, _, body = line[len(NOTICE_PREFIX):].partition("\t")
                log.info("keeper login: %s", body[:200])
                if on_notice is not None:
                    on_notice(title, body)
            elif line:
                log.info("keeper login: %s", line[:200])
                if on_line is not None:
                    on_line(line[:200])
        stdout = proc.stdout.read()
        proc.wait()
    finally:
        timer.cancel()
    for line in reversed((stdout or "").splitlines()):
        try:
            reply = json.loads(line)
        except ValueError:
            continue
        if isinstance(reply, dict) and "ok" in reply:
            return bool(reply["ok"]), str(reply.get("error") or "")
    return False, "Keeper sign-in did not finish."


class KeeperWorker:
    def __init__(self, command: list[str] | None = None, user: str = "") -> None:
        self._command = command or [sys.executable, "-m", "workshortcuts.keeper_worker"]
        self._user = user
        self.on_login_required: Callable[[], None] | None = None
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._ids = itertools.count(1)

    def busy(self) -> bool:
        """True while a request is in flight. The session answers one request at a time."""
        return self._lock.locked()

    def request(self, op: str, timeout: float = 60, **args: Any) -> dict[str, Any]:
        """Send one request and return its reply. Raises KeeperError on any failure."""
        with self._lock:
            self._ensure_started()
            number = next(self._ids)
            self._write({"id": number, "op": op, **args})
            deadline = time.monotonic() + timeout
            while True:
                reply = self._next_reply(deadline)
                if reply.get("id") != number:
                    continue
                if reply.get("ok"):
                    return reply
                if reply.get("restart"):
                    self._kill()
                raise KeeperError(str(reply.get("error") or "Keeper request failed"))

    def stop(self) -> None:
        with self._lock:
            self._kill()

    def _ensure_started(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self._kill()
        try:
            self._proc = subprocess.Popen(
                self._command,
                cwd=str(LINUX_ROOT),
                env=_child_env(self._user),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                creationflags=_NO_WINDOW,
            )
        except OSError as exc:
            raise KeeperError("Could not start the Keeper session") from exc
        self._lines = queue.Queue()
        threading.Thread(target=self._pump, args=(self._proc, self._lines), daemon=True).start()
        threading.Thread(target=self._log_stderr, args=(self._proc,), daemon=True).start()
        started = time.monotonic()
        hello = self._next_reply(started + _START_TIMEOUT_S)
        if not hello.get("ready"):
            message = str(hello.get("error") or "Keeper is not logged in. Run `keeper login` in a terminal, then try again.")
            self._kill()
            if hello.get("login_required"):
                if self.on_login_required is not None:
                    self.on_login_required()
                raise KeeperLoginRequired(message)
            raise KeeperError(message)
        log.info("Keeper session ready in %.1fs", time.monotonic() - started)

    @staticmethod
    def _log_stderr(proc: subprocess.Popen[str]) -> None:
        """The worker's own notes (why a saved login was refused). An unread pipe would stall it."""
        if proc.stderr is None:
            return
        for line in proc.stderr:
            text = re.sub(r"\S*://\S+", "<link>", line.strip())
            if text:
                log.info("%s", text[:300])

    @staticmethod
    def _pump(proc: subprocess.Popen[str], lines: queue.Queue[str | None]) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.put(line)
        lines.put(None)

    def _next_reply(self, deadline: float) -> dict[str, Any]:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._kill()
                raise KeeperError("Keeper took too long to answer. Try again.")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                self._kill()
                raise KeeperError("Keeper session ended. Run `keeper login` in a terminal if it keeps happening.")
            try:
                reply = json.loads(line)
            except ValueError:
                continue
            if isinstance(reply, dict):
                return reply

    def _write(self, payload: dict[str, Any]) -> None:
        proc = self._proc
        assert proc is not None and proc.stdin is not None
        try:
            proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            self._kill()
            raise KeeperError("Keeper session ended. Try again.") from exc

    def _kill(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.terminate()
        except OSError:
            pass
