"""Keeper Fill on Linux. Separate from the Work Shortcuts daemon.

This process owns the vault, the gold-shield tray, and the Keeper chords.
Work Shortcuts does not start it and does not listen for those keys.
"""

from __future__ import annotations

import argparse
import logging
import shutil
import signal
import subprocess
import sys
import threading

from .config import Config
from .dialogs import DialogBridge, find_local_xwayland
from .handlers import RuleHandler
from .keeper_hotkeys import KEEPER_HOTKEYS
from .keeperservice import KeeperService
from .paths import CONFIG_PATH
from .rulestore import RuleStore
from .template import TemplateEngine

log = logging.getLogger("keeperfill")


class KeeperKeyHandler:
    """Turns a Keeper chord into the matching fill action. Ignores hotstrings."""

    def __init__(self, handler: RuleHandler) -> None:
        self.inner = handler
        self.templates = handler.templates
        self._actions = {str(rule["id"]): str(rule["action"]) for rule in KEEPER_HOTKEYS}

    def handle_hotkey(self, rule_id: str) -> None:
        action = self._actions.get(rule_id, "")
        log.info("Keeper hotkey %s (%s)", rule_id, action)
        try:
            getattr(self.inner, f"_hk_{action}")()
        except Exception:
            log.exception("Keeper hotkey %s failed", rule_id)

    def handle_hotstring(self, rule_id: str, trigger: str) -> None:
        return


def _notify(title: str, body: str) -> None:
    if shutil.which("notify-send"):
        subprocess.Popen(
            ["notify-send", "--app-name=Keeper Fill", title, body],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        print("On Windows, start keeper.ahk. It owns the hotkeys and starts Keeper Fill.", file=sys.stderr)
        return 1

    from .listener import EvdevListener
    from .textinject import TextInjector
    from .x11inject import X11Injector, find_x11_display
    from .x11listener import X11Listener

    parser = argparse.ArgumentParser(description="Keeper Fill")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--config", type=str, default=str(CONFIG_PATH))
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        config = Config(path=args.config)
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    keeper = KeeperService(config)
    from .kwinwatch import tracker as window_tracker

    window_tracker.start()
    keeper.refresh_index()
    store = RuleStore()
    templates = TemplateEngine(config, store.phrase_banks)
    dialogs_started: list[DialogBridge] = []
    cleanup: list = [keeper.stop]
    listeners: list[object] = []
    keeper_ui = None

    evdev_listener: EvdevListener | None = None
    try:
        local_x11 = find_local_xwayland()
        if local_x11:
            disp, xauth = local_x11
            wayland_dialogs = DialogBridge(display=disp, xauthority=xauth)
        else:
            wayland_dialogs = DialogBridge()
            log.warning("No local Xwayland display found; dialogs may open on xrdp")
        wayland_dialogs.start()
        dialogs_started.append(wayland_dialogs)
        uinject = TextInjector()
        uinject.open()
        cleanup.append(uinject.close)
        from .hyprswallow import activate as activate_hyprland
        from .kwinswallow import activate as activate_kde

        activate_hyprland()
        activate_kde()
        evdev_handler = RuleHandler(
            config, store, uinject, wayland_dialogs, templates, session="wayland", keeper=keeper
        )
        evdev_listener = EvdevListener(
            store, KeeperKeyHandler(evdev_handler), hotkeys=KEEPER_HOTKEYS, swallow_owner="keeper"
        )
        evdev_handler.modifier_tracker = evdev_listener
        listeners.append(evdev_listener)
        from .keeperui import KeeperUI

        keeper_ui = KeeperUI(keeper, evdev_handler, *(local_x11 or (None, None)))
        if keeper_ui.start():
            evdev_handler.keeper_ui = keeper_ui
            cleanup.append(keeper_ui.stop)
            try:
                from .keeper_setup import needs_setup

                if needs_setup(config):
                    keeper_ui.show_setup()
            except Exception as exc:
                log.warning("Keeper setup check failed: %s", exc)
    except Exception as exc:
        log.warning("evdev/uinput unavailable: %s", exc)

    x11_listener: X11Listener | None = None
    try:
        from .x11inject import xauthority_for_display

        xrdp_disp = find_x11_display()
        xrdp_xauth = xauthority_for_display(xrdp_disp)
        x11_dialogs = (
            DialogBridge(display=xrdp_disp, xauthority=xrdp_xauth) if xrdp_disp else DialogBridge()
        )
        try:
            x11_dialogs.start()
            dialogs_started.append(x11_dialogs)
        except Exception as exc:
            log.warning("X11 Tk dialogs unavailable: %s", exc)
        xinject = X11Injector(x11_dialogs)
        if xrdp_disp:
            xinject.open(xrdp_disp)
        cleanup.append(xinject.close)
        x11_handler = RuleHandler(
            config, store, xinject, x11_dialogs, templates, session="x11", keeper=keeper
        )
        if keeper_ui is not None:
            x11_handler.keeper_ui = keeper_ui
        x11_listener = X11Listener(
            store,
            KeeperKeyHandler(x11_handler),
            allow_local=evdev_listener is None,
            hotkeys=KEEPER_HOTKEYS,
        )
        x11_handler.modifier_tracker = x11_listener
        listeners.append(x11_listener)
    except Exception as exc:
        log.warning("X11 backend unavailable: %s", exc)

    if not listeners:
        log.error("No input backends available (evdev and X11 both failed)")
        _notify("Keeper Fill", "No input backends available")
        for dialog in dialogs_started:
            dialog.stop()
        return 1

    stop = threading.Event()

    def _shutdown(*_args: object) -> None:
        log.info("Shutting down Keeper Fill...")
        stop.set()
        for lst in listeners:
            try:
                lst.stop()  # type: ignore[attr-defined]
            except Exception:
                pass

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    log.info("Keeper Fill starting (config=%s)", args.config)
    try:
        if evdev_listener is not None:
            try:
                evdev_listener.run_forever()
            except RuntimeError as exc:
                log.warning("%s — continuing with X11/RDP backend only", exc)
                while not stop.is_set():
                    stop.wait(0.5)
        else:
            while not stop.is_set():
                stop.wait(0.5)
    finally:
        stop.set()
        for lst in listeners:
            try:
                lst.stop()  # type: ignore[attr-defined]
            except Exception:
                pass
        for fn in cleanup:
            try:
                fn()
            except Exception:
                pass
        for dialog in dialogs_started:
            try:
                dialog.stop()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
