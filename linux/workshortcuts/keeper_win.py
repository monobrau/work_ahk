"""Keeper Fill on Windows.

``python -m workshortcuts.keeper_win`` runs the Keeper service, the Qt tray icon and fill
panel, and a command listener. keeper.ahk owns the hotkeys. Each one runs
``python -m workshortcuts.keeper_win send <command>``, which hands the command to the running
daemon over a named pipe. Typing happens inside the daemon, so passwords never pass through
AutoHotkey.

Commands: ``search`` (Ctrl+Alt+Shift+K), ``open`` (M), ``username`` (L), ``password`` (P),
``totp`` (T), ``url`` (W, the website address), ``paste`` (Space; the clipboard, or the paste box when Use box is ticked), ``toggle`` (H, hide or show the fill panel),
``ctrlaltdel`` (D, Ctrl+Alt+Del in ScreenConnect), ``login`` (from the setup window),
and ``show`` (the Start menu entry: open search without hiding it again).

The pipe is protected by a random key stored in the user's profile, so only this user's
processes can send commands.
"""

from __future__ import annotations

import argparse
import logging
import os
import subprocess
import sys
import threading
import time
from multiprocessing.connection import Client, Listener
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("workshortcuts.keeper_win")

COMMANDS = ("search", "open", "username", "password", "copypassword", "totp", "url", "paste", "toggle", "ctrlaltdel", "login", "show", "ping")
_REPLY_TIMEOUT_S = 10


def data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    path = Path(base) / "WorkShortcuts"
    path.mkdir(parents=True, exist_ok=True)
    return path


def pipe_address() -> str:
    user = os.environ.get("USERNAME") or "user"
    return rf"\\.\pipe\workshortcuts-keeper-{user}"


def load_key(path: Path) -> bytes:
    """The shared secret between the daemon and ``send``. Made once, then reused."""
    try:
        key = path.read_bytes()
        if len(key) >= 16:
            _restrict_user_file(path)
            return key
    except OSError:
        pass
    key = os.urandom(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key)
    _restrict_user_file(path)
    return key


def _restrict_user_file(path: Path) -> None:
    """Leave the file readable by this user only."""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            log.warning("Could not restrict %s", path.name)
        return
    user = os.environ.get("USERNAME")
    if not user:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
            capture_output=True,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        log.warning("Could not restrict %s", path.name)


class WinHandler:
    """What the Keeper service expects from the platform, backed by Windows."""

    session = "windows"

    def __init__(self, user32: Any, dialogs: Any) -> None:
        from .winplatform import ModifierState, WindowWatcher, WinTyper

        self.injector = WinTyper(user32)
        self.windows = WindowWatcher(user32)
        self.modifier_tracker = ModifierState(user32)
        self.dialogs = dialogs
        self.keeper_ui: Any = None


def make_dispatch(keeper: Any, handler: Any) -> Callable[[str], str]:
    actions: dict[str, Callable[[], None]] = {
        "search": lambda: keeper.search_and_fill(handler),
        "open": lambda: keeper.fill_macro(handler),
        "username": lambda: keeper.fill_field(handler, "username"),
        "password": lambda: keeper.fill_field(handler, "password"),
        "copypassword": lambda: keeper.copy_password(handler),
        "totp": lambda: keeper.fill_field(handler, "totp"),
        "url": lambda: keeper.fill_field(handler, "url"),
        "paste": lambda: keeper.fill_field(handler, "paste"),
        "toggle": lambda: keeper.toggle_panel(handler),
        "ctrlaltdel": lambda: keeper.send_ctrl_alt_del(handler),
        "login": keeper.ui_login,
        "show": lambda: keeper.show_search(handler),
        "ping": lambda: None,
    }

    def dispatch(command: str) -> str:
        name, window = _split_command(command)
        action = actions.get(name)
        if action is None:
            return "error: unknown command"

        def run(window_id: int | None = window) -> None:
            from .keeperservice import note_chord_window

            note_chord_window(window_id)
            try:
                action()
            finally:
                note_chord_window(None)

        threading.Thread(target=_guarded, args=(name, run), name=f"keeper-{name}", daemon=True).start()
        return "ok"

    return dispatch


def _split_command(command: str) -> tuple[str, int | None]:
    name, _, rest = command.strip().partition(" ")
    window = None
    if rest.strip():
        try:
            window = int(rest.strip(), 0) or None
        except ValueError:
            window = None
    return name, window


def _guarded(command: str, action: Callable[[], None]) -> None:
    try:
        action()
    except Exception:
        log.exception("Keeper command %s failed", command)


class CommandServer:
    """Accepts one short command per connection."""

    def __init__(self, address: str, authkey: bytes, dispatch: Callable[[str], str], family: str | None = None) -> None:
        self._listener = Listener(address, family=family, authkey=authkey)
        self.dispatch = dispatch
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve, name="keeper-commands", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn = self._listener.accept()
            except OSError:
                return  # closed
            except Exception:
                log.debug("Rejected a connection", exc_info=True)  # wrong key or a dropped client
                continue
            try:
                with conn:
                    if conn.poll(_REPLY_TIMEOUT_S):
                        conn.send(self.dispatch(str(conn.recv())))
            except Exception:
                log.debug("Command connection failed", exc_info=True)

    def close(self) -> None:
        try:
            self._listener.close()
        except OSError:
            pass


def send_command(command: str, address: str, authkey: bytes, family: str | None = None) -> str:
    with Client(address, family=family, authkey=authkey) as conn:
        conn.send(command)
        if not conn.poll(_REPLY_TIMEOUT_S):
            return "error: no reply"
        return str(conn.recv())


def _listen_when_free(address: str, authkey: bytes) -> CommandServer | None:
    """A restart can reach this while the previous process is still letting go of the pipe."""
    def starting(command: str) -> str:
        return "ok" if command == "ping" else "error: starting"

    deadline = time.monotonic() + 8
    while True:
        try:
            return CommandServer(address, authkey, starting, "AF_PIPE")
        except OSError:
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.4)


def _keep_stdio() -> None:
    """pythonw has no console. A print or a traceback would then die with no log line."""
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = sys.stderr


def _run_daemon(open_search: bool = False) -> int:
    _keep_stdio()
    from .config import Config
    from .dialogs import DialogBridge
    from .keeperservice import KeeperService, NotifyHooks
    from .keeperui import KeeperUI
    from .paths import CONFIG_PATH
    from .winplatform import load_user32
    from . import updatecheck

    folder = data_dir()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        filename=str(folder / "keeper.log"),
        encoding="utf-8",
    )
    # Staged update left behind when the swap helper died: re-launch it and exit so
    # holders can be stopped and the app folder replaced (or mirror-copied).
    if updatecheck.maybe_relaunch_pending_swap():
        log.info("Pending update swap relaunched; exiting so the helper can finish")
        return 0
    server = _listen_when_free(pipe_address(), load_key(folder / "keeper.key"))
    if server is None:
        log.error("Keeper Fill is already running")
        return 1
    server.start()  # accept commands while the tray window is still coming up

    config = Config(path=CONFIG_PATH)
    keeper = KeeperService(config)
    dialogs = DialogBridge()
    try:
        dialogs.start()
    except Exception:
        log.warning("Tk dialogs unavailable; choosing between several records will not work", exc_info=True)
    handler = WinHandler(load_user32(), dialogs)
    ui = KeeperUI(keeper, handler, None, None)
    if not ui.start():
        log.error("The Keeper Fill window did not start. Install PySide6: pip install PySide6")
        return 1
    if open_search:
        ui.show_search()
    handler.keeper_ui = ui
    handler.windows.own_pids.add(ui.pid)
    NotifyHooks.notify = lambda title, body: ui.notify(title, body)
    NotifyHooks.notify_action = lambda title, body: ui.notify(title, body, wait_s=120)

    server.dispatch = make_dispatch(keeper, handler)
    keeper.refresh_index()
    log.info("Keeper Fill is ready")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
        keeper.stop()
        ui.stop()
    return 0


def launch() -> int:
    """Start menu: open search when Keeper Fill is running, otherwise start it and then open search."""
    try:
        reply = send_command("show", pipe_address(), load_key(data_dir() / "keeper.key"), "AF_PIPE")
    except (OSError, EOFError):
        return _run_daemon(open_search=True)
    if reply != "ok":
        print(reply, file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    _keep_stdio()
    parser = argparse.ArgumentParser(description="Keeper Fill for Windows")
    sub = parser.add_subparsers(dest="mode")
    send = sub.add_parser("send", help="Send a command to the running daemon")
    send.add_argument("command", choices=COMMANDS)
    send.add_argument("window", nargs="?", default="")
    sub.add_parser("launch", help="Start Keeper Fill, or open it when it is already running")
    args = parser.parse_args(argv)

    if args.mode == "launch":
        return launch()
    if args.mode == "send":
        command = args.command if not args.window else f"{args.command} {args.window}"
        try:
            reply = send_command(command, pipe_address(), load_key(data_dir() / "keeper.key"), "AF_PIPE")
        except (OSError, EOFError):
            print("Keeper Fill is not running", file=sys.stderr)
            return 1
        if reply != "ok":
            print(reply, file=sys.stderr)
            return 1
        return 0
    return _run_daemon()


if __name__ == "__main__":
    raise SystemExit(main())
