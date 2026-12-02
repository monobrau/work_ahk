"""Hotkey actions for Keeper Fill on Linux."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import threading
import time
from dataclasses import replace
from typing import Any, Callable

from .keeperfill import (
    FillerEntry,
    SearchDoc,
    Step,
    VaultRecord,
    match_fillers,
    matches_all_terms,
    preferred_login,
    website_address,
)
from .clipboard import clear_text
from .clipboard import copy_text as write_clipboard_text
from .clipboard import read_text as read_clipboard_text
from .config import keeper_email
from .keeper_cache import load_search_docs, save_search_docs
from .keeperworker import KeeperWorker, run_login
from .keepervault import KeeperError, KeeperVault, SearchHit
from .kwinwatch import tracker
from .screenconnect_cad import press_ctrl_alt_del
from .windowtitle import active_window, activate_x_window, active_x_window, is_screenconnect_client

log = logging.getLogger(__name__)


_CHUNK = 6  # characters typed between focus checks
MAX_PASTE_CHARS = 4000  # the most the paste feature types, from the box or the clipboard
CLIPBOARD_CLEAR_S = 60  # a copied password stays this long, then leaves if it is still there
KEY_DELAY_DEFAULT_MS = 35  # pause between typed characters; ScreenConnect drops keys when this is too small
KEY_DELAY_MAX_MS = 70
_LOGIN_ALERT_QUIET_S = 300  # after an alert is dismissed, wait this long before offering again


_chord_window = threading.local()


def _is_security_prompt(info: Any) -> bool:
    """The local Windows Security credential box. It ignores injected keys.

    The sign-in screen drawn inside the Remote Desktop window is a normal window of the client.
    """
    name = str(getattr(info, "resource_name", "") or "").casefold()
    if name in {"credentialuibroker.exe", "consent.exe", "logonui.exe"}:
        return True
    return str(getattr(info, "resource_class", "") or "") == "Credential Dialog Xaml Host"


def note_chord_window(window_id: object) -> None:
    """Remember the window that was focused when the chord was pressed. None clears it."""
    _chord_window.id = window_id or None


def chord_window() -> object:
    return getattr(_chord_window, "id", None)


class _FocusGuard:
    """Notices the focus moving to a different window while a sequence is being typed.

    ``expected`` is the window from chord time. A different window is never adopted,
    including after a delay that was waiting for another window to appear.
    """

    def __init__(self, read: Callable[[], object], expected: object = None) -> None:
        self._read = read
        self._baseline = expected or read() or None

    def rebase(self) -> None:
        current = self._read() or None
        if current == self._baseline:
            self._baseline = current

    def moved(self) -> bool:
        return bool(self._baseline) and (self._read() or None) != self._baseline


def _clamp_key_delay(value: object, fallback: int = KEY_DELAY_DEFAULT_MS) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return fallback
    return max(0, min(KEY_DELAY_MAX_MS, value))


class KeeperService:
    def __init__(self, config: Any) -> None:
        self._config = config
        self._busy = threading.Lock()
        self._index_lock = threading.Lock()
        self._index: list[FillerEntry] | None = None
        self._search_docs: list[SearchDoc] | None = load_search_docs()  # last run's copy; refreshed at once
        self._index_at = 0.0
        self._index_error_until = 0.0
        self._refreshing = False
        self._session_ready = False  # search can use last time's list while this download is still running
        self._active: VaultRecord | None = None
        self._paste_text = ""  # the panel's paste box; memory only, kept across records
        self._paste_use_box = False  # unchecked: the paste hotkey types the clipboard instead
        self._clipboard_timer: threading.Timer | None = None
        self._target_xid = 0
        # Commander's saved login wins; this email is only used when it has none.
        self._login_user = keeper_email(config)
        self._worker = KeeperWorker(user=self._login_user)
        self._worker.on_login_required = self._on_login_required
        self._login_lock = threading.Lock()
        self._login_busy = False  # the logged-out alert is showing, or a sign-in is running
        self._login_running = False  # a sign-in is running
        self._login_quiet_until = 0.0
        self._touched = time.monotonic()
        self._idle_thread: threading.Thread | None = None
        self.on_forget: Callable[[], None] | None = None  # the window clears itself through this
        self.panel_is_open: Callable[[], bool] | None = None  # hidden means the user kept the record
        # Sync while nobody is using the session. Searching used to start it, and the open then waited.
        threading.Thread(target=self._watch_vault, name="keeper-sync", daemon=True).start()

    def stop(self) -> None:
        self._worker.stop()

    def _touch(self) -> None:
        """Record use of the open record, and start the idle watcher the first time."""
        self._touched = time.monotonic()
        if self._idle_thread is None:
            self._idle_thread = threading.Thread(target=self._watch_idle, name="keeper-idle", daemon=True)
            self._idle_thread.start()

    def _idle_limit_s(self) -> float:
        return max(0, self._config.get_int("Keeper", "panel_idle_minutes", 5)) * 60.0

    def expire_if_idle(self, now: float | None = None) -> bool:
        """Drop a record left on screen once it has gone unused for too long.

        A hidden panel is the user keeping that record. It stays until they open another one.
        """
        visible = self.panel_is_open
        if visible is not None and not visible():
            return False
        limit = self._idle_limit_s()
        if self._active is None or not limit:
            return False
        if (time.monotonic() if now is None else now) - self._touched < limit:
            return False
        self._active = None
        log.info("Keeper record cleared after %d minutes idle", int(limit // 60))
        callback = self.on_forget
        if callback is not None:
            callback()
        return True

    def _watch_idle(self) -> None:
        while True:
            time.sleep(10)
            try:
                self.expire_if_idle()
            except Exception:
                log.exception("Keeper idle check failed")

    def _on_login_required(self) -> None:
        """Keeper has no session. Offer a one-click sign-in, not more than once in a while."""
        now = time.monotonic()
        with self._login_lock:
            if self._login_busy or now < self._login_quiet_until:
                return
            self._login_busy = True
            self._login_quiet_until = now + _LOGIN_ALERT_QUIET_S
        threading.Thread(target=self._offer_login, name="keeper-login", daemon=True).start()

    def _offer_login(self) -> None:
        try:
            log.info("Keeper is logged out; offering a one-click sign-in")
            clicked = _notify_action(
                "Keeper is logged out",
                'Click to sign in. Your browser will open; finish signing in, then click "Copy login token".',
            )
            if not clicked:
                log.info("Keeper sign-in alert closed without a click")
                return
            with self._login_lock:
                if self._login_running:  # started from the tray menu while the alert was up
                    return
                self._login_running = True
            try:
                self._sign_in()
            finally:
                with self._login_lock:
                    self._login_running = False
        except Exception:
            log.exception("Keeper sign-in offer failed")
        finally:
            with self._login_lock:
                self._login_busy = False

    def ui_login(self) -> None:
        """Sign in now, from a menu item, without waiting for an alert to be clicked."""
        with self._login_lock:
            if self._login_running:
                _notify("Keeper", "Sign-in is already in progress. Finish it in your browser and on your phone.")
                return
            self._login_busy = self._login_running = True
            self._login_quiet_until = time.monotonic() + _LOGIN_ALERT_QUIET_S

        def run() -> None:
            try:
                self._sign_in()
            except Exception:
                log.exception("Keeper sign-in failed")
            finally:
                with self._login_lock:
                    self._login_busy = self._login_running = False

        threading.Thread(target=run, name="keeper-login", daemon=True).start()

    def _sign_in(self) -> None:
        log.info("Keeper sign-in started")
        self._config.reload()  # the setup window may have just saved the Keeper email
        self._login_user = keeper_email(self._config)
        ok, message = run_login(self._login_user, on_notice=_notify)
        if not ok:
            log.warning("Keeper sign-in failed: %s", message)
            _notify("Keeper", message or "Sign-in did not finish.")
            return
        log.info("Keeper sign-in succeeded")
        with self._login_lock:
            self._login_quiet_until = 0.0
        with self._index_lock:
            self._index_error_until = 0.0
        _notify("Keeper", "Signed in.")
        self.refresh_index()

    def refresh_index(self) -> None:
        """Load Native App Filler titles in the background. Does not block hotkeys."""
        ttl = float(self._config.get_int("Keeper", "index_ttl", 300))
        with self._index_lock:
            now = time.monotonic()
            if self._refreshing:
                return
            if self._index is not None and now - self._index_at < ttl:
                return
            if now < self._index_error_until:
                return
            self._refreshing = True
        threading.Thread(target=self._refresh_worker, name="keeper-index", daemon=True).start()

    def _refresh_worker(self) -> None:
        try:
            try:
                entries, docs = self._vault().index_catalog()
            except KeeperError as exc:
                log.warning("Keeper filler index unavailable: %s", exc)
                with self._index_lock:
                    self._index_error_until = time.monotonic() + 30
                return
            except Exception:
                log.exception("Keeper filler index failed")
                with self._index_lock:
                    self._index_error_until = time.monotonic() + 30
                return
            self._session_ready = True  # the worker answered, so the vault download has finished
            with self._index_lock:
                self._index = entries
                self._search_docs = docs
                self._index_at = time.monotonic()
            save_search_docs(docs)
            log.info("Keeper index has %d filler entries and %d records", len(entries), len(docs))
        finally:
            self._refreshing = False

    def _watch_vault(self) -> None:
        while True:
            time.sleep(30)
            try:
                self._sync_if_due()
            except Exception:
                log.exception("Keeper vault sync failed")

    def _sync_if_due(self) -> None:
        """Sync only when the catalog is old and the session is free, then rebuild the catalog."""
        ttl = float(self._config.get_int("Keeper", "index_ttl", 300))
        with self._index_lock:
            if self._index is None or self._refreshing or time.monotonic() < self._index_error_until:
                return
            if time.monotonic() - self._index_at < ttl:
                return
        if self._worker.busy():
            return
        try:
            self._vault().sync()
        except KeeperError as exc:
            log.warning("Keeper vault sync skipped: %s", exc)
            with self._index_lock:
                self._index_error_until = time.monotonic() + 30
            return
        self.refresh_index()

    def _fillers(self) -> list[FillerEntry]:
        self.refresh_index()
        # A stale index is fine to use while the refresh runs; only wait when there is none yet.
        deadline = time.monotonic() + 1.5
        while self._refreshing and self._index is None and time.monotonic() < deadline:
            time.sleep(0.05)
        with self._index_lock:
            return list(self._index or [])

    def fill_macro(self, handler: Any) -> None:
        if not self._busy.acquire(blocking=False):
            return
        try:
            self._remember_target(handler)
            if self._panel_open(handler) and self._active is not None:
                return  # the panel is already showing this record
            entries = self._fillers()
            window = self._window(handler)
            matched = match_fillers(window, entries)
            if not matched:
                self._search_and_show(handler)
                return
            entry = matched[0] if len(matched) == 1 else self._pick_entry(handler, matched)
            if entry is None:
                return
            record = self._load(handler, entry.uid)
            if record is None:
                return
            self._show_panel(handler, record)
        finally:
            self._busy.release()

    def show_search(self, handler: Any) -> None:
        """Open search. The start-menu entry uses this, so a second click does not hide it."""
        self._search_and_show(handler)

    def search_and_fill(self, handler: Any) -> None:
        ui = self._ui(handler)
        if ui is not None:
            ui.toggle_search()  # K hides search or brings the same search back; a fill must not swallow it
            return
        if not self._busy.acquire(blocking=False):
            return
        try:
            self._remember_target(handler)
            self._search_and_show(handler)
        finally:
            self._busy.release()

    def fill_field(self, handler: Any, which: str) -> None:
        if not self._busy.acquire(blocking=False):
            log.info("Keeper %s fill skipped: another Keeper action is still running", which)
            return
        armed = chord_window() is None
        if armed:
            note_chord_window(self._foreground_id(handler))
        try:
            self._remember_target(handler)
            record = self._active
            if which == "paste":
                if self._paste_use_box:
                    value = self._paste_text
                    if not value:
                        handler.dialogs.message("Keeper", "The paste box on the fill panel is empty.", "warning")
                        return
                else:
                    value = read_clipboard_text()
                    if not value:
                        handler.dialogs.message("Keeper", "The clipboard has no text to type.", "warning")
                        return
                    if len(value) > MAX_PASTE_CHARS:
                        handler.dialogs.message(
                            "Keeper", f"The clipboard text is longer than {MAX_PASTE_CHARS} characters. Nothing was typed.", "warning"
                        )
                        return
            else:
                if record is None:
                    self._search_and_show(handler)
                    return
                self._touch()
                if which == "username":
                    value = record.login
                    label = "username"
                elif which == "password":
                    value = record.password
                    label = "password"
                elif which == "totp":
                    try:
                        value = record.current_totp()
                    except Exception:
                        log.warning("Could not generate a TOTP code for %s", record.title)
                        handler.dialogs.message("Keeper", "Could not generate a two-factor code.", "warning")
                        return
                    label = "two-factor code"
                elif which == "url":
                    value = website_address(record.url)
                    label = "website address"
                else:
                    return
                if not value:
                    handler.dialogs.message("Keeper", f"{record.title} has no {label}.", "warning")
                    return
            log.info("Keeper %s fill: typing %d character(s)", which, len(value))
            self._wait_clear(handler)
            time.sleep(0.2)
            if self._emit_steps(handler, [Step("text", value)]):
                log.info("Keeper %s fill: typed", which)
            else:
                log.info("Keeper %s fill: nothing was typed", which)
        except KeeperError as exc:
            handler.dialogs.message("Keeper", str(exc), "error")
        except Exception:
            log.exception("Keeper field fill failed")
            handler.dialogs.message("Keeper", "Fill failed. See the daemon log.", "error")
        finally:
            if armed:
                note_chord_window(None)
            self._busy.release()

    def send_ctrl_alt_del(self, handler: Any) -> None:
        """Ctrl+Alt+Del for the remote computer in ScreenConnect. The Windows viewer maps it to Ctrl+Alt+Home.
        A real Ctrl+Alt+Del cannot be faked, and would go to this computer anyway."""
        if not self._busy.acquire(blocking=False):
            return
        try:
            self._remember_target(handler)
            window = self._window(handler)
            if not is_screenconnect_client(window):
                _notify("Keeper", "Ctrl+Alt+Del is only sent to ScreenConnect. Click into the session first.")
                return
            if getattr(handler, "windows", None) is None:
                # The Linux Java viewer sends every key on, so Ctrl+Alt+Home does nothing there.
                # Press the viewer's own Ctrl+Alt+Del button instead.
                done, message = press_ctrl_alt_del(window.pid)
                log.info("Ctrl+Alt+Del through the ScreenConnect viewer: %s", message)
                _notify("Keeper", message)
                return
            self._wait_clear(handler)
            time.sleep(0.2)
            # One chord, not a typed secret. A focus change is what ScreenConnect does with this
            # shortcut, so it must not be reported as "typing stopped" and skip the confirmation.
            self._retarget(handler)
            typer, owned, previous_delay = self._open_typer(handler)
            try:
                release = getattr(typer, "release_modifiers", None)
                if callable(release):
                    release()
                typer.tap_combo(["ctrl", "alt", "home"])
            finally:
                self._close_typer(typer, owned, previous_delay)
            log.info("Sent Ctrl+Alt+Del to the ScreenConnect session")
            _notify("Keeper", "Sent Ctrl+Alt+Del to the ScreenConnect session")
        except Exception:
            log.exception("Sending Ctrl+Alt+Del failed")
            handler.dialogs.message("Keeper", "Could not send Ctrl+Alt+Del. See the daemon log.", "error")
        finally:
            self._busy.release()

    def toggle_panel(self, handler: Any) -> None:
        ui = self._ui(handler)
        if ui is not None:
            ui.toggle_panel()

    def _ui(self, handler: Any) -> Any:
        """The Qt window for this session, when it is running."""
        ui = getattr(handler, "keeper_ui", None)
        return ui if ui is not None and ui.running else None

    def _panel_open(self, handler: Any) -> bool:
        ui = self._ui(handler)
        return ui.panel_open if ui is not None else handler.dialogs.keeper_panel_is_open()

    def ui_search(self, term: str) -> list[SearchHit]:
        return self._search(term)

    def ui_syncing(self) -> bool:
        """True while the live vault is still downloading. A later refresh stays quiet once that has finished."""
        if not self._session_ready:
            return self._refreshing
        return False

    def ui_open(self, uid: str) -> VaultRecord:
        started = time.monotonic()
        record = self._vault().get_record(uid)
        log.info("Keeper record opened in %.1fs", time.monotonic() - started)
        self._active = record
        self._touch()
        return record

    def ui_history(self) -> list[dict]:
        record = self._active
        if record is None:
            raise KeeperError("Open a record first")
        return self._vault().history(record.uid)

    def ui_use_revision(self, index: int) -> VaultRecord:
        """Fill from an older credential set. Title, notes and macros stay from the open record."""
        current = self._active
        if current is None:
            raise KeeperError("Open a record first")
        older = self._vault().get_revision(current.uid, index)
        self._active = replace(current, login=older.login, password=older.password, totp=older.totp)
        self._touch()
        return self._active

    def ui_totp(self) -> str:
        record = self._active
        if record is None:
            return ""
        try:
            return record.current_totp()
        except Exception:
            return ""

    def ui_set_paste(self, text: str) -> None:
        self._paste_text = text

    def ui_set_paste_mode(self, use_box: bool) -> None:
        self._paste_use_box = use_box

    def copy_password(self, handler: Any) -> None:
        """Put the open record's password on the clipboard. Ctrl+V pastes it, including into Windows Security."""
        record = self._active
        if record is None:
            _notify("Keeper", "Open a record first.")
            return
        value = record.password
        if not value:
            _notify("Keeper", f"{record.title} has no password.")
            return
        try:
            write_clipboard_text(value)
        except Exception:
            log.exception("Could not copy a password to the clipboard")
            _notify("Keeper", "Could not copy the password. The clipboard was busy.")
            return
        self._arm_clipboard_clear(value)
        log.info("Password copied to the clipboard")
        _notify("Keeper", "Password copied. Paste with Ctrl+V. It leaves the clipboard in 60 seconds.")

    def _arm_clipboard_clear(self, value: str) -> None:
        if self._clipboard_timer is not None:
            self._clipboard_timer.cancel()
        timer = threading.Timer(CLIPBOARD_CLEAR_S, self._clear_clipboard, args=(value,))
        timer.daemon = True
        self._clipboard_timer = timer
        timer.start()

    def _clear_clipboard(self, value: str) -> None:
        try:
            if read_clipboard_text() != value:
                return
            clear_text()
        except Exception:
            log.debug("Could not clear the clipboard", exc_info=True)

    def ui_key_delay_ms(self) -> int:
        """The pause between typed characters, in milliseconds."""
        return _clamp_key_delay(self._config.get_int("Keeper", "key_delay_ms", KEY_DELAY_DEFAULT_MS))

    def ui_set_key_delay_ms(self, ms: object) -> int:
        """Save a new pause. The next fill uses it, including after a restart."""
        value = _clamp_key_delay(ms, fallback=self.ui_key_delay_ms())
        if value != self.ui_key_delay_ms():
            self._config.set_value("Keeper", "key_delay_ms", str(value))
        return value

    def ui_touch(self) -> None:
        """The window is being used (an edit is open), so the idle clock restarts."""
        self._touch()

    def ui_totp_secret(self, uid: str) -> str:
        """The two-factor secret of the open record, for editing. Only for the record that is open."""
        record = self._active
        if record is None or record.uid != uid:
            raise KeeperError("Open the record again before editing it")
        self._touch()
        return record.totp

    def ui_save(self, uid: str, changes: dict) -> VaultRecord:
        """Save edits to the open record and return it as Keeper now has it."""
        record = self._active
        if record is None or record.uid != uid:
            raise KeeperError("Open the record again before editing it")
        self._vault().update_record(uid, changes)
        log.info("Keeper record edited (%s)", ", ".join(sorted(changes)))
        return self._reload(uid)

    def ui_folders(self) -> list[dict[str, str]]:
        """Client company folders a new record can be created in."""
        self._touch()
        if self._worker is None:
            raise KeeperError("The Keeper session is not running")
        reply = self._worker.request("folders", timeout=30)
        rows = reply.get("folders")
        return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []

    def ui_add(self, changes: dict, folder: str) -> VaultRecord:
        uid = self._vault().add_record(changes, folder)
        log.info("Keeper record added")
        return self._reload(uid)

    def _reload(self, uid: str) -> VaultRecord:
        record = self._vault().get_record(uid)
        self._active = record
        self._touch()
        with self._index_lock:
            self._index_at = 0.0  # titles and logins changed, so search has to look again
        self.refresh_index()
        return record

    def ui_fill(self, handler: Any, which: str) -> None:
        self._touch()
        self._fill_from_panel(handler, which)

    def _search_and_show(self, handler: Any) -> None:
        ui = self._ui(handler)
        if ui is not None:
            ui.show_search()
            return
        record = self._prompt_record(handler)
        if record is None:
            return
        self._show_panel(handler, record)

    def _show_panel(self, handler: Any, record: VaultRecord) -> None:
        self._active = record
        self._touch()
        self._remember_target(handler)
        ui = self._ui(handler)
        if ui is not None:
            ui.show_record(record)
            log.info("Keeper Fill panel open for %s", record.title)
            return

        def on_fill(which: str) -> None:
            threading.Thread(
                target=self._fill_from_panel,
                args=(handler, which),
                name="keeper-fill",
                daemon=True,
            ).start()

        handler.dialogs.show_keeper_panel(
            title=record.title,
            login=record.login,
            password=record.password,
            notes=record.notes,
            totp=record.current_totp,
            on_fill=on_fill,
        )
        log.info("Keeper Fill panel open for %s", record.title)

    def _fill_from_panel(self, handler: Any, which: str) -> None:
        self.fill_field(handler, which)

    def _prompt_record(self, handler: Any) -> VaultRecord | None:
        _notify("Keeper", "Search is open on the screen where the mouse is.")
        term = handler.dialogs.input_box("Keeper", "Search vault:")
        if term is None:
            return None
        term = term.strip()
        if not term:
            return None
        try:
            hits = self._search(term)
        except KeeperError as exc:
            handler.dialogs.message("Keeper", str(exc), "error")
            return None
        if not hits:
            handler.dialogs.message(
                "Keeper",
                f"No record contains every word in {term}.",
                "warning",
            )
            return None
        hit = hits[0] if len(hits) == 1 else self._pick_hit(handler, hits)
        if hit is None:
            return None
        return self._load(handler, hit.uid)

    def _load(self, handler: Any, uid: str) -> VaultRecord | None:
        try:
            record = self._vault().get_record(uid)
        except KeeperError as exc:
            handler.dialogs.message("Keeper", str(exc), "error")
            return None
        self._active = record
        self._touch()
        return record

    def _emit_steps(self, handler: Any, steps: list[Step]) -> bool:
        """Type keystrokes. ScreenConnect's Java client only forwards real keys, not a paste.

        Returns False, after telling the user, when nothing (or only part) was typed on purpose.
        """
        blocked = self._swallow_blocked()
        if blocked:
            log.warning("Nothing was typed: %s", blocked)
            _notify("Keeper", f"Nothing was typed: {blocked}")
            return False
        self._retarget(handler)
        if tracker.running and getattr(handler, "session", "") != "x11" and tracker.current_is_ours():
            log.warning("Nothing was typed: focus stayed on a Keeper Fill window")
            _notify("Keeper", "Nothing was typed: could not return focus to the app behind the panel.")
            return False
        guard = self._focus_guard(handler)
        typer, owned, previous_delay = self._open_typer(handler)
        try:
            refused = self._untypeable(typer, steps)
            if refused:
                log.warning("Refused to type: %d character(s) cannot be typed on this keyboard path", refused)
                _notify(
                    "Keeper",
                    f"Nothing was typed: {refused} character(s) in this value cannot be typed here. "
                    "Use the panel's Show button and type it yourself.",
                )
                return False
            release = getattr(typer, "release_modifiers", None)
            if callable(release):
                release()
            gap = self._field_gap_s()
            total = sum(len(step.text) for step in steps if step.kind == "text")
            sent_chars = 0
            for step in steps:
                if guard.moved():
                    return self._focus_lost(sent_chars, total)
                if step.kind == "delay":
                    time.sleep(step.seconds)
                    guard.rebase()
                    if guard.moved():
                        return self._focus_lost(sent_chars, total)
                elif step.kind == "key":
                    typer.tap_named(step.text)
                    if step.text in ("tab", "enter"):
                        time.sleep(gap)
                elif step.kind == "combo":
                    typer.tap_combo(step.text.split("+"))
                else:
                    for start in range(0, len(step.text), _CHUNK):
                        if guard.moved():
                            return self._focus_lost(sent_chars, total)
                        chunk = step.text[start : start + _CHUNK]
                        typer.type_secret(chunk)
                        sent_chars += len(chunk)
            return True
        except OSError:
            if _is_security_prompt(self._window(handler)):
                log.warning("Nothing was typed: the focused window is a Windows Security prompt")
                _notify(
                    "Keeper",
                    "Nothing was typed. Windows Security only accepts the keyboard. "
                    "Press Ctrl+Alt+Shift+C, then Ctrl+V. The sign-in screen inside the Remote Desktop window accepts typing.",
                )
                return False
            raise
        finally:
            self._close_typer(typer, owned, previous_delay)

    def _focus_guard(self, handler: Any) -> _FocusGuard:
        if not self._config.get_int("Keeper", "focus_guard", 1):
            return _FocusGuard(lambda: None)
        expected = chord_window()
        windows = getattr(handler, "windows", None)
        if windows is not None:
            return _FocusGuard(windows.foreground, expected)
        if tracker.running and getattr(handler, "session", "") != "x11":
            return _FocusGuard(tracker.current_id, expected)
        display = self._x_display(handler)
        return _FocusGuard(lambda: active_x_window(display), expected)

    @staticmethod
    def _untypeable(typer: Any, steps: list[Step]) -> int:
        count = getattr(typer, "unsupported", None)
        if not callable(count):
            return 0
        return sum(count(step.text) for step in steps if step.kind == "text")

    @staticmethod
    def _focus_lost(sent_chars: int, total: int) -> bool:
        log.warning("Stopped typing: the focused window changed after %d of %d characters", sent_chars, total)
        _notify(
            "Keeper",
            "Typing stopped because another window got focus. "
            f"{sent_chars} of {total} characters were typed.",
        )
        return False

    def _swallow_blocked(self) -> str:
        """Linux fills stop when the compositor is not swallowing this app's chords."""
        from . import hyprswallow, kwinswallow

        if hyprswallow.active and not hyprswallow.live("keeper"):
            return "Hyprland is not swallowing Keeper Fill chords."
        if kwinswallow.active and not kwinswallow.live("keeper"):
            return "KWin is not swallowing Keeper Fill chords."
        return ""

    def _foreground_id(self, handler: Any) -> object:
        windows = getattr(handler, "windows", None)
        if windows is not None:
            return windows.foreground() or None
        if tracker.running and getattr(handler, "session", "") != "x11":
            return tracker.current_id()
        return active_x_window(self._x_display(handler))

    def _open_typer(self, handler: Any) -> tuple[Any, Any, float | None]:
        delay = self._key_delay_s()
        window = self._window(handler)
        if getattr(handler, "windows", None) is None and is_screenconnect_client(window) and getattr(handler, "session", "") != "x11":
            try:
                from .x11inject import X11Injector, find_local_display

                display_name = find_local_display()
                if display_name:
                    alt = X11Injector(handler.dialogs)
                    alt.delay_s = delay
                    saved_auth = os.environ.get("XAUTHORITY")
                    alt.open(display_name)
                    if saved_auth is None:
                        os.environ.pop("XAUTHORITY", None)
                    else:
                        os.environ["XAUTHORITY"] = saved_auth
                    log.info("Typing into ScreenConnect as keystrokes on %s", display_name)
                    return alt, alt, None
            except Exception:
                log.exception("ScreenConnect keystroke path failed; using the session keyboard")
        previous = getattr(handler.injector, "delay_s", None)
        if previous is not None:
            handler.injector.delay_s = delay
        return handler.injector, None, previous

    def _close_typer(self, typer: Any, owned: Any, previous_delay: float | None) -> None:
        if owned is not None:
            try:
                owned.close()
            except Exception:
                log.debug("Could not close ScreenConnect typer", exc_info=True)
            return
        if previous_delay is not None:
            typer.delay_s = previous_delay

    def _key_delay_s(self) -> float:
        return self.ui_key_delay_ms() / 1000.0

    def _field_gap_s(self) -> float:
        return max(0, self._config.get_int("Keeper", "field_gap_ms", 250)) / 1000.0

    def _search(self, term: str) -> list[SearchHit]:
        with self._login_lock:
            alert_open, signing_in = self._login_busy, self._login_running
        with self._index_lock:
            cached = self._search_docs is not None
        if not cached:
            self._fillers()
        with self._index_lock:
            docs = None if self._search_docs is None else list(self._search_docs)
        if docs is None:
            if signing_in:
                raise KeeperError("Sign-in is still in progress. Finish the approval on your phone, then search again.")
            if alert_open:
                raise KeeperError("Keeper is logged out. Click the Keeper alert, or Sign in to Keeper in the tray menu.")
            return self._vault().search(term)
        hits = [
            SearchHit(uid=doc.uid, title=doc.title or doc.uid, folder=doc.folder, login=doc.login)
            for doc in docs
            if matches_all_terms(doc.text, term)
        ]
        # Shared admin usernames first, then client folder, sub folder, and title. No folder last.
        hits.sort(key=lambda hit: (not preferred_login(hit.login), not hit.folder, hit.folder.casefold(), hit.title.casefold()))
        return hits

    def _vault(self) -> KeeperVault:
        return KeeperVault(self._config.get("Keeper", "cli", "keeper"), worker=self._worker)

    def _x_display(self, handler: Any) -> str | None:
        if getattr(handler, "session", "") == "x11":
            return getattr(handler.injector, "_display_name", None)
        from .x11inject import find_local_display

        return find_local_display()

    def _remember_target(self, handler: Any) -> None:
        windows = getattr(handler, "windows", None)
        if windows is not None:
            active = windows.foreground()
            if active and not windows.is_ours(active):
                self._target_xid = active
            return
        if tracker.running and getattr(handler, "session", "") != "x11":
            return  # the KWin tracker already knows the app behind the panel
        display = self._x_display(handler)
        active = active_x_window(display)
        if active and active not in handler.dialogs.keeper_panel_window_ids():
            self._target_xid = active

    def _retarget(self, handler: Any) -> None:
        """Type into the app behind the fill panel when the panel is focused."""
        windows = getattr(handler, "windows", None)
        if windows is not None:
            active = windows.foreground()
            expected = chord_window()
            same = getattr(windows, "same_process", None)
            # The Remote Desktop connection bar is another window of the same client. Put the
            # session window back in front so the sign-in screen inside it receives the keys.
            if expected and active and active != expected and callable(same) and same(int(expected), active):
                windows.activate(int(expected))
                time.sleep(0.2)
                active = windows.foreground()
            if active and not windows.is_ours(active):
                self._target_xid = active
            elif self._target_xid:
                windows.activate(self._target_xid)
                time.sleep(0.2)
            return
        if tracker.running and getattr(handler, "session", "") != "x11":
            if tracker.current_is_ours():
                tracker.activate_target()
                time.sleep(0.15)
            return
        display = self._x_display(handler)
        active = active_x_window(display)
        panels = handler.dialogs.keeper_panel_window_ids()
        if active and active not in panels:
            self._target_xid = active
            return
        if self._target_xid and self._target_xid not in panels:
            activate_x_window(display, self._target_xid)
            time.sleep(0.2)

    def _window(self, handler: Any) -> Any:
        windows = getattr(handler, "windows", None)
        if windows is not None:
            active = windows.foreground()
            return windows.info(active if active and not windows.is_ours(active) else self._target_xid or None)
        display_name = getattr(handler.injector, "_display_name", None)
        return active_window(getattr(handler, "session", "wayland"), display_name)

    def _wait_clear(self, handler: Any) -> None:
        tracker = getattr(handler, "modifier_tracker", None)
        deadline = time.monotonic() + 1.5
        while tracker is not None and tracker.modifiers_down() and time.monotonic() < deadline:
            time.sleep(0.02)
        release = getattr(handler.injector, "release_modifiers", None)
        if callable(release):
            try:
                release()
            except Exception:
                log.debug("Could not release modifier keys", exc_info=True)

    def _pick_entry(self, handler: Any, entries: list[FillerEntry]) -> FillerEntry | None:
        options = [(str(index), _entry_label(entry)) for index, entry in enumerate(entries)]
        chosen = handler.dialogs.choose("Keeper", "More than one record matches this window:", options)
        if chosen is None:
            return None
        try:
            return entries[int(chosen)]
        except (ValueError, IndexError):
            return None

    def _pick_hit(self, handler: Any, hits: list[SearchHit]) -> SearchHit | None:
        options = [
            (str(index), f"{hit.folder}  ›  {hit.title or hit.uid}" if hit.folder else hit.title or hit.uid)
            for index, hit in enumerate(hits)
        ]
        chosen = handler.dialogs.choose("Keeper", "Select a record:", options)
        if chosen is None:
            return None
        try:
            return hits[int(chosen)]
        except (ValueError, IndexError):
            return None


def _entry_label(entry: FillerEntry) -> str:
    label = entry.record_title or entry.uid
    if entry.application_title:
        label = f"{label} — {entry.application_title}"
    if entry.content_filter:
        label = f"{label} — screen text not checked"
    return label


class NotifyHooks:
    """Where another platform plugs in its own notifications (Windows uses the tray icon)."""

    notify: Callable[[str, str], None] | None = None
    notify_action: Callable[[str, str], bool] | None = None


def _notify_action(title: str, body: str) -> bool:
    """Show a notification that can be clicked. Waits for it to close; True if it was clicked.

    ``default`` is that click. A second action with the same label is drawn as
    another button by xfce4-notifyd, so there is only this one.
    """
    if NotifyHooks.notify_action is not None:
        return NotifyHooks.notify_action(title, body)
    if not shutil.which("notify-send"):
        return False
    try:
        done = subprocess.run(
            [
                "notify-send",
                "--app-name=Work Shortcuts",
                "--expire-time=0",
                "--action=default=Sign in to Keeper",
                title,
                body,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
    except OSError:
        return False
    return done.stdout.strip() == "default"


def _notify(title: str, body: str) -> None:
    if NotifyHooks.notify is not None:
        NotifyHooks.notify(title, body)
        return
    if shutil.which("notify-send"):
        subprocess.Popen(
            ["notify-send", "--app-name=Work Shortcuts", title, body],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
