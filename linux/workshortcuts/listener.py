"""evdev keyboard listener: hotstring buffer + hotkey dispatch."""

from __future__ import annotations

import asyncio
import logging
import threading
from typing import Callable, Iterable

from evdev import InputDevice, categorize, ecodes, list_devices

from .handlers import RuleHandler
from .keeper_hotkeys import is_keeper_action
from .kwinwatch import tracker
from .matcher import HotstringMatcher
from .rulestore import RuleStore

log = logging.getLogger(__name__)

# Lower-cased KWin resource classes of remote-desktop clients.
_REMOTE_CLIENT_CLASSES = frozenset({"org.remmina.remmina", "remmina"})

_MOD_NAMES = frozenset({"ctrl", "alt", "shift", "meta"})
_MOD_CODES = frozenset({
    ecodes.KEY_LEFTCTRL,
    ecodes.KEY_RIGHTCTRL,
    ecodes.KEY_LEFTALT,
    ecodes.KEY_RIGHTALT,
    ecodes.KEY_LEFTSHIFT,
    ecodes.KEY_RIGHTSHIFT,
    ecodes.KEY_LEFTMETA,
    ecodes.KEY_RIGHTMETA,
})
_ALL_MOD_CODES = tuple(sorted(_MOD_CODES))
_MOD_REPLAY = {
    "ctrl": ecodes.KEY_LEFTCTRL,
    "alt": ecodes.KEY_LEFTALT,
    "shift": ecodes.KEY_LEFTSHIFT,
    "meta": ecodes.KEY_LEFTMETA,
}


def hotkey_modifier_sets(combos: Iterable[str]) -> set[frozenset[str]]:
    """Modifier sets that mean a registered hotkey chord is in progress.

    Used to EVIOCGRAB so the final key (e.g. I in ctrl+shift+i) never reaches
    the focused app. Ctrl alone is not grabbed — that would break copy/paste.
    """
    out: set[frozenset[str]] = set()
    for combo in combos:
        parts = [p for p in combo.split("+") if p]
        if len(parts) < 2:
            continue
        mods = frozenset(p for p in parts[:-1] if p in _MOD_NAMES)
        if mods:
            out.add(mods)
    return out

# Keycode -> (unshifted, shifted) for US QWERTY printable keys.
_KEYMAP: dict[int, tuple[str, str]] = {
    ecodes.KEY_A: ("a", "A"),
    ecodes.KEY_B: ("b", "B"),
    ecodes.KEY_C: ("c", "C"),
    ecodes.KEY_D: ("d", "D"),
    ecodes.KEY_E: ("e", "E"),
    ecodes.KEY_F: ("f", "F"),
    ecodes.KEY_G: ("g", "G"),
    ecodes.KEY_H: ("h", "H"),
    ecodes.KEY_I: ("i", "I"),
    ecodes.KEY_J: ("j", "J"),
    ecodes.KEY_K: ("k", "K"),
    ecodes.KEY_L: ("l", "L"),
    ecodes.KEY_M: ("m", "M"),
    ecodes.KEY_N: ("n", "N"),
    ecodes.KEY_O: ("o", "O"),
    ecodes.KEY_P: ("p", "P"),
    ecodes.KEY_Q: ("q", "Q"),
    ecodes.KEY_R: ("r", "R"),
    ecodes.KEY_S: ("s", "S"),
    ecodes.KEY_T: ("t", "T"),
    ecodes.KEY_U: ("u", "U"),
    ecodes.KEY_V: ("v", "V"),
    ecodes.KEY_W: ("w", "W"),
    ecodes.KEY_X: ("x", "X"),
    ecodes.KEY_Y: ("y", "Y"),
    ecodes.KEY_Z: ("z", "Z"),
    ecodes.KEY_1: ("1", "!"),
    ecodes.KEY_2: ("2", "@"),
    ecodes.KEY_3: ("3", "#"),
    ecodes.KEY_4: ("4", "$"),
    ecodes.KEY_5: ("5", "%"),
    ecodes.KEY_6: ("6", "^"),
    ecodes.KEY_7: ("7", "&"),
    ecodes.KEY_8: ("8", "*"),
    ecodes.KEY_9: ("9", "("),
    ecodes.KEY_0: ("0", ")"),
    ecodes.KEY_MINUS: ("-", "_"),
    ecodes.KEY_EQUAL: ("=", "+"),
    ecodes.KEY_LEFTBRACE: ("[", "{"),
    ecodes.KEY_RIGHTBRACE: ("]", "}"),
    ecodes.KEY_BACKSLASH: ("\\", "|"),
    ecodes.KEY_SEMICOLON: (";", ":"),
    ecodes.KEY_APOSTROPHE: ("'", '"'),
    ecodes.KEY_GRAVE: ("`", "~"),
    ecodes.KEY_COMMA: (",", "<"),
    ecodes.KEY_DOT: (".", ">"),
    ecodes.KEY_SLASH: ("/", "?"),
    ecodes.KEY_SPACE: (" ", " "),
}


class EvdevListener:
    def __init__(
        self,
        store: RuleStore,
        handler: RuleHandler,
        *,
        hotkeys: list[dict] | None = None,
        swallow_owner: str = "workshortcuts",
    ) -> None:
        self.store = store
        self.handler = handler
        self._fixed_hotkeys = hotkeys
        self._swallow_owner = swallow_owner
        self.matcher = HotstringMatcher()
        self._buffer = ""
        self._mods = {"ctrl": False, "alt": False, "shift": False, "meta": False}
        self._hotkey_map: dict[str, str] = {}
        self._hotkey_actions: dict[str, str] = {}
        self._stop = threading.Event()
        self._handling = False
        # (trigger, rule_id, keycode) waiting for key-up before expand.
        # Expanding on key-down races the still-held key and eats the first
        # injected character in many Wayland / Electron apps.
        self._pending: tuple[str, str, int] | None = None
        # path -> device currently EVIOCGRAB'd so the compositor does not see
        # the final key of a hotkey (otherwise Chrome still opens DevTools).
        self._grabbed: dict[str, InputDevice] = {}
        self._consumed: set[int] = set()
        self._hotkey_mod_sets: set[frozenset[str]] = set()
        # EVIOCGRAB hides physical key-ups from the compositor (per-device
        # state). A uinput key-up cannot unstick Alt/Ctrl on the K70, so
        # grab is off unless tests opt in.
        self._grab_hotkey_chords = False
        self._reload_rules()
        if hotkeys is None:
            store.on_reload(self._reload_rules)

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
        self._hotkey_mod_sets = hotkey_modifier_sets(self._hotkey_map)
        log.info("Listener rules reloaded (%d triggers, %d hotkeys)", len(self.matcher._ordered), len(self._hotkey_map))
        from .hyprswallow import sync as swallow_on_hyprland
        from .kwinswallow import sync as swallow_on_kde

        swallow_on_hyprland(self._hotkey_map, owner=self._swallow_owner)
        swallow_on_kde(self._hotkey_map, owner=self._swallow_owner)

    def stop(self) -> None:
        self._stop.set()
        from .hyprswallow import clear as clear_hyprland
        from .kwinswallow import clear as clear_kde

        clear_hyprland(self._swallow_owner)
        clear_kde(self._swallow_owner)

    def modifiers_down(self) -> bool:
        return any(self._mods.values())

    def run_forever(self) -> None:
        asyncio.run(self._async_main())

    async def _async_main(self) -> None:
        # path -> (device, task)
        active: dict[str, tuple[InputDevice, asyncio.Task]] = {}
        saw_any = False
        try:
            while not self._stop.is_set():
                await self._reconcile_devices(active)
                if active:
                    saw_any = True
                elif not saw_any:
                    # First pass with nothing readable — hard fail like before.
                    raise RuntimeError(
                        "No readable keyboard devices. Add your user to the 'input' group "
                        "(`sudo usermod -aG input $USER`) and re-login."
                    )
                await asyncio.sleep(1.0)
        finally:
            for path, (dev, task) in list(active.items()):
                task.cancel()
                self._grabbed.pop(path, None)
                try:
                    dev.close()
                except Exception:
                    pass
                active.pop(path, None)

    async def _reconcile_devices(self, active: dict[str, tuple[InputDevice, asyncio.Task]]) -> None:
        """Open new keyboards and drop tasks whose devices disappeared."""
        # Reap dead tasks (device unplugged / read failed).
        for path, (dev, task) in list(active.items()):
            if task.done():
                self._grabbed.pop(path, None)
                try:
                    dev.close()
                except Exception:
                    pass
                active.pop(path, None)
                self._reset_key_state()
                log.info("Stopped listening on %s", path)

        before = set(active)
        wanted = self._discover_keyboard_paths()
        for path in wanted:
            if path in active:
                continue
            try:
                dev = InputDevice(path)
            except Exception as exc:
                log.debug("Could not open %s: %s", path, exc)
                continue
            task = asyncio.create_task(self._read_device(dev), name=f"evdev:{path}")
            active[path] = (dev, task)
            log.info("Opened keyboard: %s (%s)", dev.name, path)

        if set(active) != before:
            log.info("Listening on %d keyboard device(s)", len(active))

    def _discover_keyboard_paths(self) -> list[str]:
        paths: list[str] = []
        for path in list_devices():
            try:
                dev = InputDevice(path)
            except PermissionError:
                continue
            except Exception:
                continue
            try:
                caps = dev.capabilities().get(ecodes.EV_KEY, [])
                name = dev.name or ""
                keep = (
                    ecodes.KEY_A in caps
                    and ecodes.KEY_Z in caps
                    and "WorkShortcuts" not in name
                    # Mice often advertise a full keymap for bindings (e.g. G502).
                    and "mouse" not in name.lower()
                )
            finally:
                # Always close the probe handle; a separate open is used for reading.
                try:
                    dev.close()
                except Exception:
                    pass
            if keep:
                paths.append(path)
        return paths

    def _reset_key_state(self) -> None:
        """Clear modifiers / pending match after device loss so typing can recover."""
        self._mods = {"ctrl": False, "alt": False, "shift": False, "meta": False}
        self._pending = None
        self._buffer = ""
        self._consumed.clear()
        for path, dev in list(self._grabbed.items()):
            try:
                dev.ungrab()
            except OSError:
                pass
            self._grabbed.pop(path, None)
        self._release_compositor_mods()

    async def _read_device(self, dev: InputDevice) -> None:
        try:
            async for event in dev.async_read_loop():
                if self._stop.is_set():
                    break
                if event.type != ecodes.EV_KEY:
                    continue
                try:
                    self._on_key(event, dev)
                except Exception:
                    log.exception("Key handler failed on %s", dev.path)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Device read failed: %s", dev.path)

    def _held_mods(self) -> frozenset[str]:
        return frozenset(name for name, on in self._mods.items() if on)

    def _sync_grab(self, dev: InputDevice) -> None:
        """Grab while a hotkey modifier chord is held so the final key is ours."""
        if not self._grab_hotkey_chords:
            return
        want = self._held_mods() in self._hotkey_mod_sets
        path = getattr(dev, "path", "") or ""
        grabbed = path in self._grabbed
        if want and not grabbed:
            try:
                dev.grab()
                self._grabbed[path] = dev
                # Compositor already saw the modifier downs. Grab swallows the
                # matching ups, which leaves Alt/Ctrl held and turns W/R into
                # Alt+W / Alt+R (or eats them). Release leftovers immediately.
                self._release_compositor_mods()
                log.debug("Grabbed %s (mods=%s)", path, "+".join(sorted(self._held_mods())) or "none")
            except OSError as exc:
                log.warning("Could not grab %s: %s", path, exc)
        elif not want and grabbed:
            try:
                dev.ungrab()
            except OSError:
                pass
            self._grabbed.pop(path, None)
            self._consumed.clear()
            self._release_compositor_mods()
            self._restore_compositor_mods()
            log.debug("Ungrabbed %s", path)

    def _release_compositor_mods(self) -> None:
        inj = getattr(self.handler, "injector", None)
        release = getattr(inj, "release_modifiers", None)
        if callable(release):
            release()
            return
        emit = getattr(inj, "emit_key", None)
        if callable(emit):
            for code in _ALL_MOD_CODES:
                emit(code, 0)

    def _restore_compositor_mods(self) -> None:
        """Re-press modifiers still physically held after ungrab."""
        emit = getattr(getattr(self.handler, "injector", None), "emit_key", None)
        if not callable(emit):
            return
        for name, code in _MOD_REPLAY.items():
            if self._mods.get(name):
                emit(code, 1)

    def _replay_key(self, code: int, value: int) -> None:
        inj = getattr(self.handler, "injector", None)
        emit = getattr(inj, "emit_key", None)
        if callable(emit):
            emit(code, value)

    def _replay_if_grabbed(self, code: int, value: int, grabbed: bool) -> None:
        if not grabbed or code in _MOD_CODES:
            return
        if code in self._consumed:
            if value == 0:
                self._consumed.discard(code)
            return
        self._replay_key(code, value)

    def _on_key(self, event, dev: InputDevice | None = None) -> None:
        key_event = categorize(event)
        code = event.code
        down = event.value == 1
        up = event.value == 0
        # value 2 = autorepeat; treat like down for buffer chars, ignore for hotkey fire

        if code in (ecodes.KEY_LEFTCTRL, ecodes.KEY_RIGHTCTRL):
            self._mods["ctrl"] = not up
            if dev is not None:
                self._sync_grab(dev)
            return
        if code in (ecodes.KEY_LEFTALT, ecodes.KEY_RIGHTALT):
            self._mods["alt"] = not up
            if dev is not None:
                self._sync_grab(dev)
            return
        if code in (ecodes.KEY_LEFTSHIFT, ecodes.KEY_RIGHTSHIFT):
            self._mods["shift"] = not up
            if dev is not None:
                self._sync_grab(dev)
            return
        if code in (ecodes.KEY_LEFTMETA, ecodes.KEY_RIGHTMETA):
            self._mods["meta"] = not up
            if dev is not None:
                self._sync_grab(dev)
            return

        grabbed = bool(dev is not None and getattr(dev, "path", "") in self._grabbed)

        if _remote_client_focused():
            # The remote machine runs its own AHK with the same hotstrings and
            # hotkeys; expanding here too would double-fire. Keeper Fill is
            # different: Hyprland swallows its chord, so the guest never sees
            # it, and the local vault is what has to type into the session.
            if down and any(self._mods.values()):
                combo = self._current_combo(code)
                rule_id = self._hotkey_map.get(combo)
                if rule_id and is_keeper_action(self._hotkey_actions.get(combo)):
                    self._buffer = ""
                    self._pending = None
                    if grabbed:
                        self._consumed.add(code)
                    log.info("Hotkey consume %s -> %s", combo, rule_id)
                    self._dispatch(lambda: self.handler.handle_hotkey(rule_id))
                    return
            self._buffer = ""
            self._pending = None
            self._replay_if_grabbed(code, event.value, grabbed)
            return

        if self._handling:
            # The launcher blocks in its own window, so the chord that opened it
            # has to close it from here. Other keys are replayed: skipping them
            # is what ate W/R while a prompt was up.
            if down and self._dismiss_launcher(code):
                if grabbed:
                    self._consumed.add(code)
                return
            self._replay_if_grabbed(code, event.value, grabbed)
            return

        if self._pending is not None:
            trigger, rid, pending_code = self._pending
            if up and code == pending_code:
                self._pending = None
                log.info("Hotstring fire %r -> %s", trigger, rid)
                self._dispatch(lambda t=trigger, r=rid: self.handler.handle_hotstring(r, t))
                return
            self._replay_if_grabbed(code, event.value, grabbed)
            return

        # Hotkeys fire on key-down when modifiers present.
        if down and any(self._mods.values()):
            combo = self._current_combo(code)
            rule_id = self._hotkey_map.get(combo)
            if rule_id:
                self._buffer = ""
                if grabbed:
                    self._consumed.add(code)
                log.info("Hotkey consume %s -> %s", combo, rule_id)
                self._dispatch(lambda: self.handler.handle_hotkey(rule_id))
                return

        # Physical key was exclusive to us; replay chords that are not ours
        # (e.g. Ctrl+Shift+T new tab) so the focused app still sees them.
        self._replay_if_grabbed(code, event.value, grabbed)

        if not down and event.value != 2:
            return

        # Ignore when modifiers held (except shift for typing)
        if self._mods["ctrl"] or self._mods["alt"] or self._mods["meta"]:
            self._buffer = ""
            return

        if code == ecodes.KEY_BACKSPACE:
            self._buffer = self._buffer[:-1]
            return

        if code in (ecodes.KEY_ENTER, ecodes.KEY_TAB, ecodes.KEY_ESC):
            # Boundary characters — still append newline/tab for matching if needed
            if code == ecodes.KEY_ENTER:
                ch = "\n"
            elif code == ecodes.KEY_TAB:
                ch = "\t"
            else:
                self._buffer = ""
                return
            self._buffer, match = self.matcher.append_and_match(self._buffer, ch)
            if match:
                log.info("Hotstring pending %r -> %s", match.trigger, match.rule_id)
                self._buffer = ""
                self._pending = (match.trigger, match.rule_id, code)
            return

        pair = _KEYMAP.get(code)
        if not pair:
            return
        ch = pair[1] if self._mods["shift"] else pair[0]
        log.debug("buf+%r -> %r", ch, self._buffer + ch)
        self._buffer, match = self.matcher.append_and_match(self._buffer, ch)
        if match:
            log.info("Hotstring pending %r -> %s", match.trigger, match.rule_id)
            self._buffer = ""
            self._pending = (match.trigger, match.rule_id, code)

    def _dismiss_launcher(self, code: int) -> bool:
        if self._hotkey_actions.get(self._current_combo(code)) != "open_sc_tool_launcher":
            return False
        from .sclauncher import hide_open_launcher

        return hide_open_launcher()

    def _current_combo(self, code: int) -> str:
        parts = []
        if self._mods["ctrl"]:
            parts.append("ctrl")
        if self._mods["alt"]:
            parts.append("alt")
        if self._mods["shift"]:
            parts.append("shift")
        if self._mods["meta"]:
            parts.append("meta")
        key_name = _keycode_name(code)
        parts.append(key_name)
        return "+".join(parts)

    def _dispatch(self, fn: Callable[[], None]) -> None:
        def run() -> None:
            self._handling = True
            try:
                fn()
            except Exception:
                log.exception("Rule handler crashed")
            finally:
                self._handling = False
                self._buffer = ""

        threading.Thread(target=run, name="rule-handler", daemon=True).start()


def _remote_client_focused() -> bool:
    """True when a remote-desktop client (Remmina) has focus. Fails open."""
    info = tracker.current()
    return bool(info and info.resource_class.casefold() in _REMOTE_CLIENT_CLASSES)


def _keycode_name(code: int) -> str:
    special = {
        ecodes.KEY_GRAVE: "grave",
        ecodes.KEY_SLASH: "slash",
        ecodes.KEY_ESC: "esc",
        ecodes.KEY_ENTER: "enter",
        ecodes.KEY_SPACE: "space",
        ecodes.KEY_TAB: "tab",
    }
    if code in special:
        return special[code]
    name = ecodes.KEY.get(code, f"key_{code}")
    if isinstance(name, (list, tuple)):
        name = name[0]
    name = str(name).lower()
    if name.startswith("key_"):
        name = name[4:]
    return name


def _normalize_combo(combo: str) -> str:
    parts = [p.strip().lower() for p in combo.replace(" ", "").split("+") if p.strip()]
    order = {"ctrl": 0, "alt": 1, "shift": 2, "meta": 3}
    mods = sorted([p for p in parts[:-1]], key=lambda p: order.get(p, 9))
    key = parts[-1] if parts else ""
    if key in {"`", "backtick"}:
        key = "grave"
    if key in {"?", "question"}:
        key = "slash"
    if key == "control":
        # malformed
        pass
    norm_mods = []
    for m in mods:
        if m in {"ctrl", "control"}:
            norm_mods.append("ctrl")
        elif m in {"meta", "super", "win"}:
            norm_mods.append("meta")
        else:
            norm_mods.append(m)
    return "+".join(norm_mods + ([key] if key else ""))
