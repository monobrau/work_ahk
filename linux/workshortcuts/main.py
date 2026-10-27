"""Daemon entrypoint for Work Shortcuts on Linux."""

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
from .keeperservice import KeeperService
from .listener import EvdevListener
from .paths import CONFIG_PATH, LINUX_ROOT
from .rulestore import RuleStore
from .template import TemplateEngine
from .textinject import TextInjector
from .x11inject import X11Injector, find_x11_display
from .x11listener import X11Listener

log = logging.getLogger("workshortcuts")


def _notify(title: str, body: str) -> None:
    if shutil.which("notify-send"):
        subprocess.Popen(
            ["notify-send", "--app-name=Work Shortcuts", title, body],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Work Shortcuts Linux daemon")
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

    store = RuleStore()
    keeper = KeeperService(config)
    from .kwinwatch import tracker as window_tracker

    window_tracker.start()
    keeper.refresh_index()
    dialogs_started: list[DialogBridge] = []
    templates = TemplateEngine(config, store.phrase_banks)

    stop = threading.Event()
    store.start_poller(interval_s=1.0, stop_event=stop)

    listeners: list[object] = []
    cleanup: list = [keeper.stop]

    # Local console: evdev + uinput + wl-copy; dialogs on local Xwayland (not xrdp).
    evdev_listener: EvdevListener | None = None
    try:
        local_x11 = find_local_xwayland()
        if local_x11:
            disp, xauth = local_x11
            wayland_dialogs = DialogBridge(display=disp, xauthority=xauth)
        else:
            # Fallback: still try default Tk (may be wrong if DISPLAY=:10).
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
        evdev_listener = EvdevListener(store, evdev_handler)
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
            except Exception as exc:  # the setup window is a convenience; never block startup
                log.warning("Keeper setup check failed: %s", exc)
    except Exception as exc:
        log.warning("evdev/uinput unavailable: %s", exc)

    # xrdp / X11 remote: RECORD + XTest + Tk clipboard/dialogs on the xrdp DISPLAY.
    x11_listener: X11Listener | None = None
    try:
        from .x11inject import xauthority_for_display

        xrdp_disp = find_x11_display()
        xrdp_xauth = xauthority_for_display(xrdp_disp)
        x11_dialogs = (
            DialogBridge(display=xrdp_disp, xauthority=xrdp_xauth)
            if xrdp_disp
            else DialogBridge()
        )
        try:
            x11_dialogs.start()
            dialogs_started.append(x11_dialogs)
        except Exception as exc:
            log.warning("X11 Tk dialogs unavailable (hotkey prompts on RDP may fail): %s", exc)
        xinject = X11Injector(x11_dialogs)
        # Best-effort open now; listener also reconnects when DISPLAY appears.
        if xrdp_disp:
            xinject.open(xrdp_disp)
        cleanup.append(xinject.close)
        x11_handler = RuleHandler(
            config, store, xinject, x11_dialogs, templates, session="x11", keeper=keeper
        )
        # When evdev is up, never RECORD local XWayland — that double-pastes.
        x11_listener = X11Listener(
            store, x11_handler, allow_local=evdev_listener is None
        )
        x11_handler.modifier_tracker = x11_listener
        listeners.append(x11_listener)
    except Exception as exc:
        log.warning("X11 backend unavailable: %s", exc)

    if not listeners:
        log.error("No input backends available (evdev and X11 both failed)")
        _notify("Work Shortcuts Error", "No input backends available")
        for d in dialogs_started:
            d.stop()
        return 1

    def _shutdown(*_args: object) -> None:
        log.info("Shutting down...")
        stop.set()
        for lst in listeners:
            try:
                lst.stop()  # type: ignore[attr-defined]
            except Exception:
                pass

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    _notify("Work Shortcuts Ready", f"Loaded from {LINUX_ROOT}")
    log.info("Work Shortcuts daemon starting (config=%s)", args.config)

    threads: list[threading.Thread] = []
    if x11_listener is not None:
        t = threading.Thread(target=x11_listener.run_forever, name="x11-listener", daemon=True)
        t.start()
        threads.append(t)
        log.info("X11/RDP listener thread started")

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
        for d in dialogs_started:
            try:
                d.stop()
            except Exception:
                pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
