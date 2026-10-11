"""Daemon side of the long-lived Keeper session (``keeper_worker``)."""

from __future__ import annotations

import itertools
import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
from typing import Any

from .keepervault import KeeperError
from .paths import LINUX_ROOT

log = logging.getLogger(__name__)

_START_TIMEOUT_S = 120


class KeeperWorker:
    def __init__(self, command: list[str] | None = None) -> None:
        self._command = command or [sys.executable, "-m", "workshortcuts.keeper_worker"]
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._ids = itertools.count(1)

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
        env = os.environ.copy()
        root = str(LINUX_ROOT)
        env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        try:
            self._proc = subprocess.Popen(
                self._command,
                cwd=root,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise KeeperError("Could not start the Keeper session") from exc
        self._lines = queue.Queue()
        threading.Thread(target=self._pump, args=(self._proc, self._lines), daemon=True).start()
        started = time.monotonic()
        hello = self._next_reply(started + _START_TIMEOUT_S)
        if not hello.get("ready"):
            message = str(hello.get("error") or "Keeper is not logged in. Run `keeper login` in a terminal, then try again.")
            self._kill()
            raise KeeperError(message)
        log.info("Keeper session ready in %.1fs", time.monotonic() - started)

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
