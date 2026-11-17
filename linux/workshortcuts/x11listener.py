"""X11 RECORD listener for xrdp / remote sessions (keys never hit local evdev)."""

from __future__ import annotations

import logging
import threading
from typing import Callable

from Xlib import XK, X, display
from Xlib.ext import record
from Xlib.protocol import rq

from .handlers import RuleHandler
from .keeper_hotkeys import is_keeper_action
from .listener import _normalize_combo
from .matcher import HotstringMatcher
from .rulestore import RuleStore
from .x11inject import (
    _display_number,
    apply_xauth_for_display,
    find_local_display,
    find_x11_display,
)

log = logging.getLogger(__name__)


class X11Listener:
    def __init__(
        self,
        store: RuleStore,
        handler: RuleHandler,
        *,
        allow_local: bool = False,
        hotkeys: list[dict] | None = None,
    ) -> None:
        self.store = store
        self.handler = handler
        self._fixed_hotkeys = hotkeys
        # Only fall back to local XWayland when evdev is unavailable.
        self.allow_local = allow_local
        self.matcher = HotstringMatcher()
        self._buffer = ""
        self._mods = {"ctrl": False, "alt": False, "shift": False, "meta": False}
        self._hotkey_map: dict[str, str] = {}
        self._hotkey_actions: dict[str, str] = {}
        self._stop = threading.Event()
        self._handling = False
        self._pending: tuple[str, str, int] | None = None
        self._local_dpy: display.Display | None = None
        self._record_dpy: display.Display | None = None
        self._ctx = None
        self._reload_rules()
        if hotkeys is None:
            store.on_reload(self._reload_rules)

    def modifiers_down(self) -> bool:
        return any(self._mods.values())

    def _reload_rules(self) -> None:
        if self._fixed_hotkeys is None:
            self.matcher.set_triggers(self.store.trigger_map())
            self.handler.templates.set_phrase_banks(self.store.phrase_banks)
            rules = self.store.enabled_hotkeys()
        else:
            self.matcher.set_triggers({})
            rules = self._fixed_hotkeys
        self._hotkey_map = {}
        self._hotkey_actions = {}
        for hk in rules:
            if self._fixed_hotkeys is None and is_keeper_action(hk.get("action")):
                continue
            combo = _normalize_combo(hk.get("combo", ""))
            if combo:
                self._hotkey_map[combo] = hk["id"]
                self._hotkey_actions[combo] = str(hk.get("action") or "")
        log.info(
            "X11 listener rules reloaded (%d triggers, %d hotkeys)",
            len(self.matcher._ordered),
            len(self._hotkey_map),
        )

    def stop(self) -> None:
        self._stop.set()
        local = self._local_dpy
        ctx = self._ctx
        if local is not None and ctx is not None:
            try:
                local.record_disable_context(ctx)
                local.flush()
            except Exception:
                pass

    def run_forever(self) -> None:
        """Connect (and reconnect) to an X11 display until stopped."""
        while not self._stop.is_set():
            name = find_x11_display()
            if name is None and self.allow_local:
                name = find_local_display()
            if not name:
                self._stop.wait(2.0)
                continue
            try:
                self._run_session(name)
            except Exception:
                log.exception("X11 listener session failed on %s", name)
            if self._stop.wait(2.0):
                break

    def _run_session(self, display_name: str) -> None:
        num = _display_number(display_name)
        if num is not None and num < 10 and not self.allow_local:
            log.info("Skipping local X11 display %s (evdev already covers the console)", display_name)
            self._stop.wait(2.0)
            return
        apply_xauth_for_display(display_name)
        local_dpy = display.Display(display_name)
        record_dpy = display.Display(display_name)
        self._local_dpy = local_dpy
        self._record_dpy = record_dpy
        if not record_dpy.has_extension("RECORD"):
            local_dpy.close()
            record_dpy.close()
            self._local_dpy = None
            self._record_dpy = None
            raise RuntimeError(f"RECORD extension missing on {display_name}")

        log.info("X11 listening on %s (xrdp/remote keyboards)", display_name)

        ctx = record_dpy.record_create_context(
            0,
            [record.AllClients],
            [
                {
                    "core_requests": (0, 0),
                    "core_replies": (0, 0),
                    "ext_requests": (0, 0, 0, 0),
                    "ext_replies": (0, 0, 0, 0),
                    "delivered_events": (0, 0),
                    "device_events": (X.KeyPress, X.KeyRelease),
                    "errors": (0, 0),
                    "client_started": False,
                    "client_died": False,
                }
            ],
        )
        self._ctx = ctx

        def callback(reply) -> None:
            if self._stop.is_set():
                return
            if reply.category != record.FromServer:
                return
            if reply.client_swapped:
                return
            if not reply.data or reply.data[0] < 2:
                return
            data = reply.data
            while data:
                event, data = rq.EventField(None).parse_binary_value(
                    data, record_dpy.display, None, None
                )
                if event.type in (X.KeyPress, X.KeyRelease):
                    self._on_key(event)

        try:
            record_dpy.record_enable_context(ctx, callback)
        finally:
            try:
                record_dpy.record_free_context(ctx)
            except Exception:
                pass
            try:
                local_dpy.close()
            except Exception:
                pass
            try:
                record_dpy.close()
            except Exception:
                pass
            self._local_dpy = None
            self._record_dpy = None
            self._ctx = None

    def _on_key(self, event) -> None:
        down = event.type == X.KeyPress
        up = event.type == X.KeyRelease
        keycode = event.detail
        dpy = self._local_dpy
        if dpy is None:
            return

        keysym = dpy.keycode_to_keysym(keycode, 0)
        raw_name = XK.keysym_to_string(keysym) or ""
        if isinstance(raw_name, bytes):
            raw_name = raw_name.decode("utf-8", errors="ignore")
        name = raw_name

        if keysym in (XK.XK_Control_L, XK.XK_Control_R):
            self._mods["ctrl"] = not up
            return
        if keysym in (XK.XK_Alt_L, XK.XK_Alt_R, XK.XK_Meta_L, XK.XK_Meta_R):
            self._mods["alt"] = not up
            return
        if keysym in (XK.XK_Shift_L, XK.XK_Shift_R):
            self._mods["shift"] = not up
            return
        if keysym in (XK.XK_Super_L, XK.XK_Super_R):
            self._mods["meta"] = not up
            return

        if self._handling:
            if down and self._hotkey_actions.get(self._current_combo(keysym, name)) == "open_sc_tool_launcher":
                from .sclauncher import hide_open_launcher

                if hide_open_launcher():
                    return
            return

        if self._pending is not None:
            trigger, rid, pending_code = self._pending
            if up and keycode == pending_code:
                self._pending = None
                log.info("Hotstring fire %r -> %s", trigger, rid)
                self._dispatch(lambda t=trigger, r=rid: self.handler.handle_hotstring(r, t))
            return

        if down and any(self._mods.values()):
            combo = self._current_combo(keysym, name)
            rule_id = self._hotkey_map.get(combo)
            if rule_id:
                self._buffer = ""
                self._dispatch(lambda: self.handler.handle_hotkey(rule_id))
                return

        if not down:
            return

        if self._mods["ctrl"] or self._mods["alt"] or self._mods["meta"]:
            self._buffer = ""
            return

        if keysym == XK.XK_BackSpace:
            self._buffer = self._buffer[:-1]
            return

        if keysym in (XK.XK_Return, XK.XK_KP_Enter, XK.XK_Tab, XK.XK_Escape):
            if keysym == XK.XK_Escape:
                self._buffer = ""
                return
            ch = "\n" if keysym in (XK.XK_Return, XK.XK_KP_Enter) else "\t"
            self._buffer, match = self.matcher.append_and_match(self._buffer, ch)
            if match:
                self._buffer = ""
                self._pending = (match.trigger, match.rule_id, keycode)
            return

        ch = self._char_from_key(dpy, keycode, keysym)
        if not ch:
            return
        self._buffer, match = self.matcher.append_and_match(self._buffer, ch)
        if match:
            self._buffer = ""
            self._pending = (match.trigger, match.rule_id, keycode)

    def _char_from_key(self, dpy: display.Display, keycode: int, keysym: int) -> str | None:
        shift = self._mods["shift"]
        ks = dpy.keycode_to_keysym(keycode, 1 if shift else 0) or keysym
        raw = XK.keysym_to_string(ks)
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="ignore")
        if raw and len(raw) == 1:
            return raw
        if ks == XK.XK_space:
            return " "
        return None

    def _current_combo(self, keysym: int, name: str) -> str:
        parts = []
        if self._mods["ctrl"]:
            parts.append("ctrl")
        if self._mods["alt"]:
            parts.append("alt")
        if self._mods["shift"]:
            parts.append("shift")
        if self._mods["meta"]:
            parts.append("meta")
        key = _keysym_name(keysym, name)
        parts.append(key)
        return "+".join(parts)

    def _dispatch(self, fn: Callable[[], None]) -> None:
        def run() -> None:
            self._handling = True
            try:
                fn()
            finally:
                self._handling = False
                self._buffer = ""

        threading.Thread(target=run, name="x11-rule-handler", daemon=True).start()


def _keysym_name(keysym: int, string_name: str) -> str:
    special = {
        XK.XK_grave: "grave",
        XK.XK_slash: "slash",
        XK.XK_question: "slash",
        XK.XK_Escape: "esc",
        XK.XK_Return: "enter",
        XK.XK_KP_Enter: "enter",
        XK.XK_space: "space",
        XK.XK_Tab: "tab",
    }
    if keysym in special:
        return special[keysym]
    if string_name:
        return string_name.lower()
    return f"key_{keysym}"
