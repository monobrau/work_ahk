"""Keeper Fill tray icon, search window, and fill panel (Qt).

Runs as a child of the daemon. It exchanges one JSON object per line with the daemon
over stdin and stdout, so vault data never touches the session bus. The daemon does
the vault access and the typing; this process only shows things and sends requests.
"""

from __future__ import annotations

import itertools
import json
import logging
import os
import secrets
import shutil
import string
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .keeperfill import website_address

log = logging.getLogger(__name__)

from PySide6.QtCore import QCoreApplication, QEvent, QObject, QPoint, QRect, QSettings, QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QAction,
    QColor,
    QCursor,
    QDesktopServices,
    QFontMetrics,
    QGuiApplication,
    QIcon,
    QInputMethodEvent,
    QPainter,
    QPalette,
    QPixmap,
    QTextCharFormat,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSlider,
    QSpinBox,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from . import updatecheck

ICON = Path(__file__).resolve().parent.parent / "data" / "icons" / "keeper-fill.svg"


def _tray_icon() -> QIcon:
    """Windows drops a tray icon whose bitmap has no size or a scaled device ratio."""
    icon = QIcon(str(ICON))
    if sys.platform != "win32":
        return icon
    fixed = QIcon()
    for size in (16, 24, 32, 48):
        source = icon.pixmap(size, size)
        if source.isNull():
            continue
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.drawPixmap(pixmap.rect(), source)
        painter.end()
        fixed.addPixmap(pixmap)
    return fixed if not fixed.isNull() else icon
SETTINGS_URL = "http://127.0.0.1:17865/"
SERVICE_UNIT = "workshortcuts.service"
GUI_UNIT = "workshortcuts-gui.service"
KEEPER_UNIT = "keeper-fill.service"
# The daemon listens for hotkeys and hotstrings. The GUI unit is the editor.
USER_UNITS = (SERVICE_UNIT, GUI_UNIT)
UPDATE_FIRST_CHECK_MS = 60 * 1000  # a minute after start, so the check does not compete with start-up
UPDATE_CHECK_EVERY_MS = 6 * 60 * 60 * 1000
# Space, not V: on Linux the daemon cannot swallow the key, so V would also paste in the app behind.
PASTE_KEY = "Space"
HOTKEY_HINT = f"Ctrl+Alt+Shift +  K search  L login  C copy  P password  T token  W website  {PASTE_KEY} paste  D Ctrl+Alt+Del  H hide"
_EDIT_FIELD_NAMES = {
    "title": "title",
    "notes": "notes",
    "login": "login",
    "password": "password",
    "totp": "two-factor secret",
}
_PASSWORD_CHARS = string.ascii_letters + string.digits + "!@#$%^&*-_"
_DIGIT_COLOR = QColor("#1565c0")  # same blue as the Windows panel
_SYMBOL_COLOR = QColor("#c62828")  # same red as the Windows panel


def _color_characters(entry: QLineEdit) -> None:
    """Numbers blue and symbols red while the text is shown, so 0/O and 1/l/I can be told apart."""
    attributes = []
    if entry.echoMode() == QLineEdit.Normal:
        for index, char in enumerate(entry.text()):
            if char.isalpha() or char.isspace():
                continue
            style = QTextCharFormat()
            style.setForeground(_DIGIT_COLOR if char.isdigit() else _SYMBOL_COLOR)
            # Input method formats are placed relative to the cursor.
            start = index - entry.cursorPosition()
            attributes.append(QInputMethodEvent.Attribute(QInputMethodEvent.TextFormat, start, 1, style))
    read_only = entry.isReadOnly()
    entry.setReadOnly(False)  # a read-only line edit ignores the event that carries the formats
    QCoreApplication.sendEvent(entry, QInputMethodEvent("", attributes))
    entry.setReadOnly(read_only)


_PASTE_USE_TIP = f"Unchecked: Ctrl+Alt+Shift+{PASTE_KEY} and Fill type what is on the clipboard. Checked: they type the paste box text"
_COPY_TIP = "Copy this field, then Ctrl+V. Ctrl+Alt+Shift+C copies the password. Removed after 60 seconds"
_CLIPBOARD_CLEAR_MS = 60_000
_EDIT_KEEPALIVE_MS = 20_000  # while an edit is open, tell the daemon the window is in use


class _UpdateSignals(QObject):
    """Carries a background git result back to the window's thread."""

    checked = Signal(object, bool)  # an UpdateStatus or an error message, and whether the user asked
    updated = Signal(object)  # the changed files, or an error message


class Bridge(QObject):
    """JSON-lines link to the daemon."""

    message = Signal(object)
    closed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self._ids = itertools.count(1)
        self._callbacks: dict[int, Callable[[dict[str, Any]], None]] = {}
        self._write_lock = threading.Lock()
        self.message.connect(self._dispatch)
        threading.Thread(target=self._read, name="daemon-link", daemon=True).start()

    def request(self, op: str, callback: Callable[[dict[str, Any]], None] | None = None, **args: Any) -> None:
        number = next(self._ids)
        if callback is not None:
            self._callbacks[number] = callback
        self._send({"id": number, "op": op, **args})

    def _send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, separators=(",", ":")) + "\n"
        with self._write_lock:
            try:
                sys.stdout.write(line)
                sys.stdout.flush()
            except (BrokenPipeError, ValueError):
                self.closed.emit()

    def _read(self) -> None:
        for line in sys.stdin:
            try:
                self.message.emit(json.loads(line))
            except ValueError:
                continue
        self.closed.emit()

    def _dispatch(self, payload: object) -> None:
        if not isinstance(payload, dict):
            return
        number = payload.get("id")
        if number is not None:
            callback = self._callbacks.pop(number, None)
            if callback is not None:
                callback(payload)
            return
        self.on_command(payload)

    def on_command(self, payload: dict[str, Any]) -> None:  # replaced by the app
        pass


def _revision_text(row: dict[str, Any], short: bool = False) -> str:
    stamp = time.strftime("%Y-%m-%d", time.localtime(int(row.get("time") or 0))) if row.get("time") else "unknown date"
    version = str(row.get("version") or "")
    if short:
        return f"{version}, set {stamp}"
    changed = ", ".join(str(item) for item in row.get("changed") or [])
    by = f" by {row['by']}" if row.get("by") else ""
    note = f"  ·  {changed} changed" if changed else ""
    return f"{version}  ·  {stamp}{by}{note}"


def _win_set_foreground(hwnd: int) -> None:
    """Take the keyboard from whatever is in front. Windows refuses this from a background process
    unless that process's thread is briefly joined to the foreground thread."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.c_void_p]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.BringWindowToTop.argtypes = [wintypes.HWND]
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD

    foreground = user32.GetForegroundWindow()
    fg_thread = user32.GetWindowThreadProcessId(foreground, None) if foreground else 0
    this_thread = kernel32.GetCurrentThreadId()
    attached = bool(fg_thread and fg_thread != this_thread and user32.AttachThreadInput(this_thread, fg_thread, True))
    try:
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
    finally:
        if attached:
            user32.AttachThreadInput(this_thread, fg_thread, False)


def _center_on_pointer_screen(window: QWidget) -> None:
    screen = QGuiApplication.screenAt(QCursor.pos()) or QGuiApplication.primaryScreen()
    area = screen.availableGeometry()
    frame = window.frameGeometry()
    frame.moveCenter(area.center())
    window.move(frame.topLeft())


def _place_on_hyprland_monitor(title: str) -> bool:
    """Center ``title`` on the monitor under the cursor, in Hyprland's coordinates.

    Qt's screen list can disagree with Hyprland when a monitor is rotated, which puts
    the window off the real screens. Returns False when the window is not mapped yet.
    """
    from .hyprwatch import _command

    clients = json.loads(_command("j/clients"))
    window = next((client for client in clients if client.get("title") == title), None)
    if not window:
        return False
    width, height = (int(n) for n in (window.get("size") or [560, 420])[:2])
    monitors = json.loads(_command("j/monitors"))
    cx, cy = (int(n) for n in _command("cursorpos").replace(" ", "").split(","))
    monitor = next(
        (
            one
            for one in monitors
            if one["x"] <= cx < one["x"] + one["width"] and one["y"] <= cy < one["y"] + one["height"]
        ),
        monitors[0] if monitors else None,
    )
    if monitor is None:
        return False
    x = int(monitor["x"] + max(0, (monitor["width"] - width) // 2))
    y = int(monitor["y"] + max(0, (monitor["height"] - height) // 2))
    safe = title.replace("\\", "\\\\").replace('"', '\\"')
    _command(
        "eval hl.dispatch(hl.dsp.window.move({ x = %d, y = %d, window = \"title:^%s$\" }))" % (x, y, safe)
    )
    return True


def _placed_on_a_screen(pos: QPoint, size: QSize) -> bool:
    """A spot saved while another monitor was attached can sit completely off the screens in use now."""
    rect = QRect(pos, QSize(max(size.width(), 440), max(size.height(), 200)))
    for screen in QGuiApplication.screens():
        overlap = rect.intersected(screen.availableGeometry())
        if overlap.width() >= 80 and overlap.height() >= 40:
            return True
    return False


_HIT_PARTS = Qt.UserRole + 1  # (company, title, username) for the delegate
_COMPANY_COLOR = "#d08a2e"
_USERNAME_COLOR = "#3aa0a8"
_COMPANY_COLOR_SELECTED = "#ffd08a"  # lighter, so they still read on the highlight color
_USERNAME_COLOR_SELECTED = "#9ff0f5"


def _fit_hit_line(metrics: QFontMetrics, width: int, company: str, title: str, username: str) -> list[tuple[str, str]]:
    """One result row, as (text, role) pieces that fit in ``width`` pixels.

    The login stays whole. The record title gives up space first, then the company.
    """
    pieces: list[tuple[str, str]] = []
    if company:
        pieces.append((company, "company"))
        pieces.append(("  ›  ", "dim"))
    pieces.append((title or "(untitled)", "title"))
    login: list[tuple[str, str]] = [("  —  ", "dim"), (username, "login")] if username else []

    def width_of(parts: list[tuple[str, str]]) -> int:
        return sum(metrics.horizontalAdvance(text) for text, _role in parts)

    def elide(parts: list[tuple[str, str]], budget: int) -> list[tuple[str, str]]:
        if not parts or budget <= 0:
            return []
        if width_of(parts) <= budget:
            return parts
        room = budget - width_of(parts[:-1])
        if room > 0:
            shortened = metrics.elidedText(parts[-1][0], Qt.ElideRight, room)
            return parts[:-1] + [(shortened, parts[-1][1])] if shortened else parts[:-1]
        return elide(parts[:-1], budget)

    login_w = width_of(login)
    if login and login_w >= width:
        return elide(login, width)
    return elide(pieces, width - login_w) + login


class _HitDelegate(QStyledItemDelegate):
    """Result row: company, title and username in three colors, lighter ones on the selected row."""

    def paint(self, painter, option, index) -> None:  # noqa: N802
        parts = index.data(_HIT_PARTS)
        if not parts:
            super().paint(painter, option, index)
            return
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.text = ""
        style = opt.widget.style() if opt.widget else QApplication.style()
        style.drawControl(QStyle.CE_ItemViewItem, opt, painter, opt.widget)

        company, title, username = (str(part) for part in parts)
        selected = bool(opt.state & QStyle.State_Selected)
        colors = {
            "company": QColor(_COMPANY_COLOR_SELECTED if selected else _COMPANY_COLOR),
            "title": opt.palette.color(QPalette.HighlightedText if selected else QPalette.Text),
            "login": QColor(_USERNAME_COLOR_SELECTED if selected else _USERNAME_COLOR),
            "dim": opt.palette.color(QPalette.HighlightedText if selected else QPalette.PlaceholderText),
        }
        metrics = QFontMetrics(opt.font)
        rect = style.subElementRect(QStyle.SE_ItemViewItemText, opt, opt.widget)
        baseline = rect.top() + (rect.height() + metrics.ascent() - metrics.descent()) // 2
        painter.save()
        painter.setFont(opt.font)
        painter.setClipRect(rect)
        x = rect.left()
        for text, role in _fit_hit_line(metrics, rect.width(), company, title, username):
            painter.setPen(colors[role])
            painter.drawText(x, baseline, text)
            x += metrics.horizontalAdvance(text)
        painter.restore()


class SearchWindow(QWidget):
    def __init__(
        self,
        bridge: Bridge,
        on_record: Callable[[dict[str, Any]], None],
        on_new: Callable[[], None] = lambda: None,
    ) -> None:
        super().__init__()
        self._bridge = bridge
        self._on_record = on_record
        self._on_new = on_new
        self._seq = 0
        self._hits: list[tuple[str, str]] = []
        self.setWindowTitle("Keeper Fill — search")
        self.setWindowIcon(QIcon(str(ICON)))
        self.setWindowFlags(Qt.Window | Qt.WindowStaysOnTopHint)
        self.resize(980, 620)

        layout = QVBoxLayout(self)
        self._input = QLineEdit()
        self._input.setPlaceholderText("Search vault — every word must match, any order")
        self._input.setClearButtonEnabled(True)
        self._list = QListWidget()
        self._list.setItemDelegate(_HitDelegate(self._list))
        self._status = QLabel("")
        self._opening = False
        self._syncing = QLabel("⟳ Syncing vault…")
        self._syncing.setToolTip("Getting the latest records from Keeper. Results may be missing recent changes until it finishes.")
        self._syncing.setStyleSheet("color: palette(link);")
        self._syncing.hide()
        layout.addWidget(self._input)
        layout.addWidget(self._list, 1)
        bottom = QHBoxLayout()
        self.paste = QLineEdit()  # same text as the panel's paste box; KeeperApp keeps them together
        self.paste.setPlaceholderText(f"Paste box, Ctrl+Alt+Shift+{PASTE_KEY}")
        self.paste.setClearButtonEnabled(True)
        self.paste.setToolTip("Kept for every record until Keeper Fill restarts. Never saved to disk")
        self.paste.setMinimumWidth(200)
        self.paste_use = QCheckBox("Use box")  # same state as the panel's; KeeperApp keeps them together
        self.paste_use.setToolTip(_PASTE_USE_TIP)
        paste_fill = QPushButton("Fill")
        paste_fill.setToolTip("Type the clipboard, or the paste box text when Use box is checked, into the app behind this window")
        paste_fill.clicked.connect(self._fill_paste)
        new_button = QPushButton("New record…")
        new_button.setToolTip("Add a new login to your vault")
        new_button.clicked.connect(self._new_record)
        bottom.addWidget(self.paste)
        bottom.addWidget(self.paste_use)
        bottom.addWidget(paste_fill)
        bottom.addWidget(self._status, 1)
        bottom.addWidget(self._syncing)
        bottom.addWidget(new_button)
        layout.addLayout(bottom)

        self._sync_poll = QTimer(self)
        self._sync_poll.setInterval(1000)
        self._sync_poll.timeout.connect(self._check_sync)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(180)
        self._timer.timeout.connect(self._search)
        self._input.textChanged.connect(lambda _text: self._timer.start())
        self._input.returnPressed.connect(self._open_current)
        self._input.installEventFilter(self)
        self._list.itemActivated.connect(lambda _item: self._open_current())

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:
        if obj is self._input and event.type() == QEvent.KeyPress and self._list.count():
            key = event.key()
            if key in (Qt.Key_Down, Qt.Key_Up):
                row = self._list.currentRow() + (1 if key == Qt.Key_Down else -1)
                self._list.setCurrentRow(max(0, min(self._list.count() - 1, row)))
                return True
        return super().eventFilter(obj, event)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() == Qt.Key_Escape:
            self.hide()
            return
        super().keyPressEvent(event)

    def _select_query(self) -> None:
        """The search box gets the keyboard with its text selected, so the next character replaces it."""
        self._input.setFocus()
        self._input.selectAll()

    def _query_is_selected(self) -> bool:
        text = self._input.text()
        return not text or self._input.selectedText() == text

    def present(self) -> None:
        # Hyprland places the window itself. Qt's screen geometry is the XWayland layout, which
        # disagrees with Hyprland when a monitor is rotated, and that puts the window offscreen.
        if not os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
            _center_on_pointer_screen(self)
        self.show()
        self.raise_()
        self.activateWindow()
        self._select_query()
        if sys.platform == "win32" and QGuiApplication.platformName() == "windows":
            self._grab_focus_windows(0)  # a background process is not allowed to take the keyboard on the first ask
        elif QGuiApplication.platformName() == "xcb" or os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
            self._grab_focus(0)
        if os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
            QTimer.singleShot(50, lambda: self._place_hyprland(0))
        self._check_sync()
        self._sync_poll.start()

    def _grab_focus_windows(self, attempt: int) -> None:
        """Keep asking until the search box has the keyboard. Stop if it was closed or the user moved on."""
        if not self.isVisible() or attempt > 8:
            return
        if self.isActiveWindow() and self._input.hasFocus() and self._query_is_selected():
            return
        focused = QApplication.focusWidget()
        if attempt and focused not in (None, self._input) and self.isAncestorOf(focused):
            return
        _win_set_foreground(int(self.winId()))
        self.raise_()
        self.activateWindow()
        self._select_query()
        QTimer.singleShot(60, lambda: self._grab_focus_windows(attempt + 1))

    def _place_hyprland(self, attempt: int) -> None:
        if not self.isVisible() or attempt > 5:
            return
        try:
            placed = _place_on_hyprland_monitor(self.windowTitle())
        except (OSError, ValueError, json.JSONDecodeError):
            return
        if not placed:
            QTimer.singleShot(150, lambda: self._place_hyprland(attempt + 1))

    def _grab_focus(self, attempt: int) -> None:
        """KWin keeps focus on the app the hotkey was pressed in unless asked the way a pager asks.
        Hyprland may not have mapped the window yet at the first ask, so keep asking until it is active."""
        if attempt and (not self.isVisible() or (self.isActiveWindow() and self._query_is_selected())):
            return
        if attempt > 5:
            return
        if QGuiApplication.platformName() == "xcb":
            from .windowtitle import activate_x_window

            activate_x_window(os.environ.get("DISPLAY"), int(self.winId()))
        if os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
            from .hyprwatch import _command

            try:
                _command('eval hl.dispatch(hl.dsp.focus({ window = "title:^Keeper Fill — search$" }))')
            except OSError:
                pass
        self._select_query()
        QTimer.singleShot(50 if attempt == 0 else 150, lambda: self._grab_focus(attempt + 1))

    def hideEvent(self, event) -> None:  # noqa: N802
        self._sync_poll.stop()
        super().hideEvent(event)

    def _check_sync(self) -> None:
        def done(reply: dict[str, Any]) -> None:
            syncing = bool(reply.get("syncing"))
            self._syncing.setVisible(syncing)
            if syncing and getattr(self, "_opening", False):
                self._status.setText("Loading the vault. This record opens when that finishes.")

        self._bridge.request("status", done)

    def _new_record(self) -> None:
        self.hide()
        self._on_new()

    def _fill_paste(self) -> None:
        def done(reply: dict[str, Any]) -> None:
            if not reply.get("ok"):
                self._status.setText(str(reply.get("error") or "Fill failed"))

        self._bridge.request("fill", done, which="paste")

    def _search(self) -> None:
        term = self._input.text().strip()
        self._seq += 1
        mine = self._seq
        if not term:
            self._list.clear()
            self._status.setText("")
            return
        self._status.setText("Searching…")

        def done(reply: dict[str, Any]) -> None:
            if mine != self._seq:
                return
            if not reply.get("ok"):
                self._status.setText(str(reply.get("error") or "Search failed"))
                return
            self._syncing.setVisible(bool(reply.get("syncing")))
            rows = reply.get("hits", [])
            self._hits = [(str(row[0]), str(row[1])) for row in rows]
            self._list.clear()
            for row in rows:
                title = str(row[1]) or "(untitled)"
                folder = str(row[2]) if len(row) > 2 else ""
                login = str(row[3]) if len(row) > 3 else ""
                plain = f"{folder}  ›  {title}" if folder else title
                item = QListWidgetItem(f"{plain}  —  {login}" if login else plain, self._list)
                item.setData(_HIT_PARTS, (folder, title, login))
                item.setToolTip(item.text())
            if self._hits:
                self._list.setCurrentRow(0)
            extra = " (first 200 shown)" if reply.get("truncated") else ""
            self._status.setText(f"{len(self._hits)} match(es){extra}" if self._hits else "No record has every word")

        self._bridge.request("search", done, term=term)

    def _open_current(self) -> None:
        row = self._list.currentRow()
        if row < 0 and len(self._hits) == 1:
            row = 0
        if row < 0 or row >= len(self._hits):
            return
        uid, _title = self._hits[row]
        self._status.setText("Opening…")
        self._opening = True

        def done(reply: dict[str, Any]) -> None:
            self._opening = False
            if not reply.get("ok"):
                self._status.setText(str(reply.get("error") or "Could not open the record"))
                return
            self.hide()
            self._on_record(reply["record"])

        self._bridge.request("open", done, uid=uid)


class PanelWindow(QWidget):
    """Always-on-top fill panel. It does not take focus, so the app behind keeps typing focus."""

    def __init__(self, bridge: Bridge) -> None:
        super().__init__()
        self._bridge = bridge
        self._settings = QSettings("workshortcuts", "keeper-fill")
        self.has_record = False
        self.editing = False
        self._creating = False
        self._folder_load = 0
        self._record: dict[str, Any] = {}
        self._original: dict[str, str] = {}
        self._row_labels: dict[str, QLabel] = {}
        self._fill_buttons: list[QPushButton] = []
        self._show_button: QPushButton | None = None
        self._copied = ""
        self._clipboard_clear = QTimer(self)
        self._clipboard_clear.setSingleShot(True)
        self._clipboard_clear.timeout.connect(self._clear_copied)
        self._typing_paste = False
        self._focus_target: QWidget | None = None
        self._delay_asked = False
        self._delay_touched = False
        self._delay_sent: int | None = None
        self.setWindowTitle("Keeper Fill")
        self.setWindowIcon(QIcon(str(ICON)))
        self.setWindowFlags(Qt.Tool | Qt.WindowStaysOnTopHint | Qt.WindowDoesNotAcceptFocus)
        self.setAttribute(Qt.WA_ShowWithoutActivating, True)
        self.setMinimumWidth(440)

        layout = QVBoxLayout(self)
        self._title = QLabel("")
        font = self._title.font()
        font.setBold(True)
        font.setPointSize(font.pointSize() + 2)
        self._title.setFont(font)
        self._title.setWordWrap(True)
        layout.addWidget(self._title)
        self._title_edit = QLineEdit()
        self._title_edit.setPlaceholderText("Title")
        self._title_edit.hide()
        layout.addWidget(self._title_edit)

        history_row = QHBoxLayout()
        self._revision_note = QLabel("")
        self._revision_note.setStyleSheet("color: #b36b00; font-weight: bold;")
        self._revision_note.setWordWrap(True)
        self._history_button = QPushButton("History")
        self._history_button.setFocusPolicy(Qt.NoFocus)
        self._history_button.setToolTip("Show earlier logins, passwords and tokens for this record")
        self._history_button.clicked.connect(self._toggle_history)
        self._edit_button = QPushButton("Edit")
        self._edit_button.setFocusPolicy(Qt.NoFocus)
        self._edit_button.setToolTip("Change this record in your vault. Keeper keeps the old version in its history")
        self._edit_button.clicked.connect(self.begin_edit)
        hide_button = QPushButton("Hide")
        hide_button.setFocusPolicy(Qt.NoFocus)
        hide_button.setToolTip("Hide the panel and keep the record open. Ctrl+Alt+Shift+H shows it again")
        hide_button.clicked.connect(self.hide)
        history_row.addWidget(self._revision_note, 1)
        history_row.addWidget(self._edit_button)
        history_row.addWidget(self._history_button)
        history_row.addWidget(hide_button)
        layout.addLayout(history_row)
        self._history = QListWidget()
        self._history.setFocusPolicy(Qt.NoFocus)
        self._history.setMaximumHeight(130)
        self._history.itemClicked.connect(self._pick_revision)
        self._history.hide()
        self._history_uid = ""
        self._current_uid = ""
        self._revisions: list[dict[str, Any]] = []
        layout.addWidget(self._history)

        self._login = self._row(layout, "Login", "username")
        self._password = self._row(layout, "Password", "password", secret=True)
        self._password.textChanged.connect(lambda _text: _color_characters(self._password))
        self._show_button.toggled.connect(lambda _checked: _color_characters(self._password))
        self._token = self._row(layout, "Two-factor code", "totp")
        self._url = self._row(layout, "Website Address", "url")
        self._countdown = QLabel("")
        layout.addWidget(self._countdown)

        paste_row = QHBoxLayout()
        paste_name = QLabel("Paste box")
        paste_name.setMinimumWidth(110)
        self._paste = QLineEdit()
        self._paste.setPlaceholderText(f"Type or paste text here, then Ctrl+Alt+Shift+{PASTE_KEY}")
        self._paste.setClearButtonEnabled(True)
        self._paste.setToolTip("Kept for every record until Keeper Fill restarts. Never saved to disk")
        self._paste.textChanged.connect(lambda text: self._bridge.request("paste_text", text=text))
        self._paste.returnPressed.connect(self._release_focus)
        self._paste.installEventFilter(self)
        self._paste_use = QCheckBox("Use box")
        self._paste_use.setFocusPolicy(Qt.NoFocus)
        self._paste_use.setToolTip(_PASTE_USE_TIP)
        self._paste_use.clicked.connect(lambda checked: self._bridge.request("paste_mode", use_box=checked))
        paste_copy = QPushButton("Copy")
        paste_copy.setFocusPolicy(Qt.NoFocus)
        paste_copy.setToolTip(_COPY_TIP)
        paste_copy.clicked.connect(lambda: self._copy(self._paste))
        paste_fill = QPushButton("Fill")
        paste_fill.setFocusPolicy(Qt.NoFocus)
        paste_fill.clicked.connect(lambda: self._fill("paste"))
        self._fill_buttons.append(paste_fill)
        paste_row.addWidget(paste_name)
        paste_row.addWidget(self._paste, 1)
        paste_row.addWidget(self._paste_use)
        paste_row.addWidget(paste_copy)
        paste_row.addWidget(paste_fill)
        layout.addLayout(paste_row)

        delay_row = QHBoxLayout()
        delay_name = QLabel("Character delay")
        delay_name.setMinimumWidth(110)
        self._delay_slider = QSlider(Qt.Orientation.Horizontal)
        self._delay_slider.setRange(0, 70)
        self._delay_slider.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._delay_slider.setToolTip("Pause between typed characters. Drag right if a remote session drops keys")
        self._delay_box = QSpinBox()
        self._delay_box.setRange(0, 70)
        self._delay_box.setSuffix(" ms")
        self._delay_box.setValue(35)
        self._delay_slider.setValue(35)
        self._delay_box.setFixedWidth(84)
        self._delay_box.setToolTip("Type a number of milliseconds, from 0 to 70. Saved in config.ini and used for every fill")
        self._delay_box.installEventFilter(self)
        self._delay_slider.valueChanged.connect(self._delay_box.setValue)
        self._delay_box.valueChanged.connect(self._delay_slider.setValue)
        self._delay_slider.sliderReleased.connect(self._save_delay)
        self._delay_box.editingFinished.connect(self._save_delay)
        delay_row.addWidget(delay_name)
        delay_row.addWidget(self._delay_slider, 1)
        delay_row.addWidget(self._delay_box)
        layout.addLayout(delay_row)

        layout.addWidget(QLabel("Notes"))
        self._notes = QPlainTextEdit()
        self._notes.setReadOnly(True)
        self._notes.setFocusPolicy(Qt.NoFocus)
        self._notes.setMinimumHeight(90)
        layout.addWidget(self._notes, 1)

        self._folder_row = QWidget()
        folder_row = QHBoxLayout(self._folder_row)
        folder_row.setContentsMargins(0, 0, 0, 0)
        folder_name = QLabel("Client folder")
        folder_name.setMinimumWidth(110)
        self._folder = QComboBox()
        self._folder.setFocusPolicy(Qt.StrongFocus)
        folder_row.addWidget(folder_name)
        folder_row.addWidget(self._folder, 1)
        self._folder_row.hide()
        layout.addWidget(self._folder_row)

        self._edit_bar = QWidget()
        bar = QHBoxLayout(self._edit_bar)
        bar.setContentsMargins(0, 0, 0, 0)
        generate = QPushButton("Generate password")
        generate.clicked.connect(self._generate_password)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self._cancel_edit)
        save = QPushButton("Save to Keeper")
        save.setDefault(True)
        save.clicked.connect(self._save_edit)
        bar.addWidget(generate)
        bar.addStretch(1)
        bar.addWidget(cancel)
        bar.addWidget(save)
        self._edit_bar.hide()
        layout.addWidget(self._edit_bar)

        hint = QLabel(HOTKEY_HINT)
        hint.setStyleSheet("color: gray; font-size: 9pt;")
        layout.addWidget(hint)

        self._tick = QTimer(self)
        self._tick.setInterval(1000)
        self._tick.timeout.connect(self._refresh_token)
        self._edit_timer = QTimer(self)
        self._edit_timer.setInterval(_EDIT_KEEPALIVE_MS)
        self._edit_timer.timeout.connect(lambda: self._bridge.request("touch"))

    def _row(self, layout: QVBoxLayout, label: str, which: str, secret: bool = False) -> QLineEdit:
        row = QHBoxLayout()
        name = QLabel(label)
        name.setMinimumWidth(110)
        self._row_labels[which] = name
        entry = QLineEdit()
        entry.setReadOnly(True)
        entry.setFocusPolicy(Qt.NoFocus)
        row.addWidget(name)
        row.addWidget(entry, 1)
        if secret:
            entry.setEchoMode(QLineEdit.Password)
            show = QPushButton("Show")
            show.setFocusPolicy(Qt.NoFocus)
            show.setCheckable(True)

            def toggle(checked: bool) -> None:
                entry.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)
                show.setText("Hide" if checked else "Show")

            show.toggled.connect(toggle)
            show.toggled.connect(lambda _checked: self._mask_secret())
            self._show_button = show
            row.addWidget(show)
        copy = QPushButton("Copy")
        copy.setFocusPolicy(Qt.NoFocus)
        copy.setToolTip(_COPY_TIP)
        copy.clicked.connect(lambda: self._copy(entry))
        fill = QPushButton("Fill")
        fill.setFocusPolicy(Qt.NoFocus)
        fill.clicked.connect(lambda: self._fill(which))
        self._fill_buttons.append(fill)
        row.addWidget(copy)
        row.addWidget(fill)
        layout.addLayout(row)
        return entry

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802
        if (
            obj in (self._paste, getattr(self, "_delay_box", None))
            and event.type() == QEvent.MouseButtonPress
            and not self.editing
            and not self._typing_paste
        ):
            self._focus_target = obj if isinstance(obj, QWidget) else self._paste
            QTimer.singleShot(0, self._take_focus)  # not while Qt is still delivering this click
        return super().eventFilter(obj, event)

    def _take_focus(self) -> None:
        """The panel never takes focus, so the app behind keeps it. Typing in the paste box needs it."""
        if self.editing or self._typing_paste or not self.isVisible():
            return
        self.setWindowFlag(Qt.WindowDoesNotAcceptFocus, False)
        self.setAttribute(Qt.WA_ShowWithoutActivating, False)
        self._typing_paste = True  # after the flag change, whose hide must not undo this
        self.show()  # changing the window flags hides it
        self.raise_()
        self.activateWindow()
        target = self._focus_target or self._paste
        target.setFocus()
        if target is self._delay_box:
            target.selectAll()

    def _release_focus(self) -> None:
        if not self._typing_paste or self.editing:
            return
        self._typing_paste = False
        visible = self.isVisible()
        self._paste.clearFocus()
        self._delay_box.clearFocus()
        self.setWindowFlag(Qt.WindowDoesNotAcceptFocus, True)
        self.setAttribute(Qt.WA_ShowWithoutActivating, True)
        if visible:
            self.show()

    def changeEvent(self, event: QEvent) -> None:  # noqa: N802
        if event.type() == QEvent.ActivationChange and self._typing_paste and not self.isActiveWindow():
            QTimer.singleShot(0, self._release_focus)  # clicked back into the app
        super().changeEvent(event)

    def set_record(self, record: dict[str, Any], revision: str = "") -> None:
        self.has_record = True
        self._current_uid = str(record.get("uid") or "")
        if self._current_uid != self._history_uid:
            self._history_uid = ""
            self._revisions = []
            self._history.clear()
            self._history.hide()
            self._history_button.setText("History")
        self._record = dict(record)
        self._edit_button.setEnabled(not revision)  # an older version is for filling only
        self._revision_note.setText(f"Older credentials: {revision}" if revision else "")
        self._title.setText(str(record.get("title") or "Keeper"))
        self._login.setText(str(record.get("login") or ""))
        self._password.setText(str(record.get("password") or ""))
        self._notes.setPlainText(str(record.get("notes") or "No notes"))
        self._token.setText("—" if record.get("has_totp") else "No token on this record")
        self._url.setText(str(record.get("url") or ""))
        self._countdown.setText("")
        self._refresh_token()

    def clear_record(self) -> None:
        """Forget the record: empty every field and hide. The next open starts from search.
        The paste box is not part of the record, so it keeps its text."""
        self._end_edit()  # unsaved edits go with it, like everything else on the panel
        self._release_focus()
        self.has_record = False
        self._record = {}
        self._current_uid = self._history_uid = ""
        self._revisions = []
        self._history.clear()
        self._history.hide()
        self._history_button.setText("History")
        for entry in (self._login, self._password, self._token, self._url):
            entry.clear()
        self._title.clear()
        self._revision_note.clear()
        self._countdown.clear()
        self._notes.clear()
        self.hide()

    def begin_edit(self) -> None:
        """Make the open record editable. The two-factor secret is fetched first; the view has none."""
        uid = str(self._record.get("uid") or "")
        if self.editing or not self.has_record or not uid or self._revision_note.text():
            return
        self._countdown.setText("Loading the editable values…")

        def done(reply: dict[str, Any]) -> None:
            if not reply.get("ok"):
                self._countdown.setText(str(reply.get("error") or "Could not start editing"))
                return
            self._enter_edit(str(reply.get("totp") or ""), creating=False)

        self._bridge.request("edit", done, uid=uid)

    def begin_new(self) -> None:
        """Start an empty record. It can only be saved into a client folder."""
        if self.editing:
            return
        self.set_record({})
        self._enter_edit("", creating=True)
        self._load_client_folders()

    def _enter_edit(self, totp: str, creating: bool) -> None:
        self._typing_paste = False  # the edit holds focus now and gives it back when it ends
        self.editing = True
        self._creating = creating
        record = self._record
        self._original = {
            "title": str(record.get("title") or ""),
            "login": str(record.get("login") or ""),
            "password": str(record.get("password") or ""),
            "notes": str(record.get("notes") or ""),
            "totp": totp,
        }
        self._history.hide()
        self._history_button.setText("History")
        self._title.hide()
        self._title_edit.setText(self._original["title"])
        self._title_edit.show()
        self._login.setText(self._original["login"])
        self._password.setText(self._original["password"])
        self._token.setText(totp)
        self._token.setPlaceholderText("base32 secret or otpauth:// link; empty for none")
        self._notes.setPlainText(self._original["notes"])
        self._row_labels["totp"].setText("Two-factor secret")
        self._countdown.setText("New record" if creating else "Editing. Nothing is saved until you click Save to Keeper.")
        self._folder_row.setVisible(creating)
        for entry in (self._login, self._password, self._token):
            entry.setReadOnly(False)
            entry.setFocusPolicy(Qt.StrongFocus)
        self._notes.setReadOnly(False)
        self._notes.setFocusPolicy(Qt.StrongFocus)
        self._mask_secret()
        for button in (*self._fill_buttons, self._history_button, self._edit_button):
            button.setEnabled(False)
        self._edit_bar.show()
        # The panel normally never takes focus. While editing it has to, to receive typing.
        self.setWindowFlag(Qt.WindowDoesNotAcceptFocus, False)
        self.setAttribute(Qt.WA_ShowWithoutActivating, False)
        self.show()
        self.adjustSize()
        self.raise_()
        self.activateWindow()
        self._title_edit.setFocus()
        self._edit_timer.start()

    def _end_edit(self) -> None:
        if not self.editing:
            return
        self._edit_timer.stop()
        self.editing = False
        self._creating = False
        self._original = {}
        self._title_edit.hide()
        self._title_edit.clear()
        self._title.show()
        for entry in (self._login, self._password, self._token):
            entry.setReadOnly(True)
            entry.setFocusPolicy(Qt.NoFocus)
        self._notes.setReadOnly(True)
        self._notes.setFocusPolicy(Qt.NoFocus)
        self._token.setEchoMode(QLineEdit.Normal)
        self._token.setPlaceholderText("")
        self._row_labels["totp"].setText("Two-factor code")
        for button in (*self._fill_buttons, self._history_button, self._edit_button):
            button.setEnabled(True)
        self._edit_bar.hide()
        self._edit_bar.setEnabled(True)
        self._folder_row.hide()
        self.setWindowFlag(Qt.WindowDoesNotAcceptFocus, True)
        self.setAttribute(Qt.WA_ShowWithoutActivating, True)
        self.show()  # changing the window flags hides it
        self.adjustSize()

    def _mask_secret(self) -> None:
        """While editing, the two-factor secret is hidden unless the password is shown."""
        if self.editing and self._show_button is not None:
            self._token.setEchoMode(QLineEdit.Normal if self._show_button.isChecked() else QLineEdit.Password)

    def _generate_password(self) -> None:
        self._password.setText("".join(secrets.choice(_PASSWORD_CHARS) for _ in range(20)))
        if self._show_button is not None:
            self._show_button.setChecked(True)  # so the new password can be seen before saving

    def _changes(self) -> dict[str, str]:
        """The fields that differ from what was loaded. Unchanged secrets are not sent again."""
        now = {
            "title": self._title_edit.text().strip(),
            "login": self._login.text().strip(),
            "password": self._password.text(),
            "notes": self._notes.toPlainText(),
            "totp": self._token.text().strip(),
        }
        before = {key: value.strip() if key in ("title", "login", "totp") else value for key, value in self._original.items()}
        return {key: value for key, value in now.items() if value != before.get(key, "")}

    def _save_edit(self) -> None:
        changes = self._changes()
        title = changes.get("title", self._original.get("title", ""))
        folder = ""
        if self._creating:
            folder = str(self._folder.currentData() or "")
            if not title:
                self._countdown.setText("A new record needs a title")
                return
            if not folder:
                self._countdown.setText("Choose a client folder")
                return
        if not changes:
            self._countdown.setText("Nothing was changed")
            return
        if self._creating:
            question = f"Add “{title}” to the {self._folder.currentText()} folder?"
        else:
            what = ", ".join(_EDIT_FIELD_NAMES[key] for key in changes)
            question = (
                f"Save changes to “{title}”?\n\nChanged: {what}.\n"
                "Keeper keeps the previous version in the record's history."
            )
        answer = QMessageBox.question(
            self, "Save to Keeper", question, QMessageBox.Save | QMessageBox.Cancel, QMessageBox.Cancel
        )
        if answer != QMessageBox.Save:
            return
        self._edit_bar.setEnabled(False)
        self._countdown.setText("Saving…")

        def done(reply: dict[str, Any]) -> None:
            if not reply.get("ok"):
                self._edit_bar.setEnabled(True)
                self._countdown.setText(str(reply.get("error") or "Could not save"))
                return
            self._end_edit()
            self.set_record(reply["record"])
            self._countdown.setText("Saved to Keeper")

        if self._creating:
            self._bridge.request("new", done, changes=changes, folder=folder)
        else:
            self._bridge.request("save", done, uid=str(self._record.get("uid") or ""), changes=changes)

    def _load_client_folders(self) -> None:
        self._folder_load += 1
        load = self._folder_load
        self._folder.clear()
        self._folder.addItem("Loading client folders…", "")
        self._folder.setEnabled(False)

        def done(reply: dict[str, Any]) -> None:
            if load != self._folder_load or not self._creating:
                return
            self._folder.clear()
            rows = [row for row in reply.get("folders", []) if isinstance(row, dict) and row.get("uid") and row.get("name")]
            if not reply.get("ok") or not rows:
                self._folder.addItem("No client folders", "")
                self._countdown.setText(str(reply.get("error") or "No client folders to put this record in"))
                return
            if len(rows) != 1:
                self._folder.addItem("Choose a client folder", "")
            for row in rows:
                self._folder.addItem(str(row["name"]), str(row["uid"]))
            if len(rows) == 1:
                self._folder.setCurrentIndex(0)
            self._folder.setEnabled(True)
            self.adjustSize()

        self._bridge.request("folders", done)

    def _cancel_edit(self) -> None:
        if self._changes():
            answer = QMessageBox.question(
                self, "Discard changes?", "Discard your changes to this record?",
                QMessageBox.Discard | QMessageBox.Cancel, QMessageBox.Cancel,
            )
            if answer != QMessageBox.Discard:
                return
        creating = self._creating
        self._end_edit()
        if creating:
            # Restore whatever the daemon still has loaded; do not leave has_record false
            # while L/P/T would still type the previous credential.
            self._bridge.request("active", self._restore_active_or_clear)
        else:
            self.set_record(self._record)

    def _restore_active_or_clear(self, reply: dict[str, Any]) -> None:
        record = reply.get("record") if reply.get("ok") else None
        if isinstance(record, dict) and record.get("uid"):
            self.set_record(record)
            self.hide()
            return
        self.clear_record()

    def warn(self, text: str) -> None:
        self._countdown.setText(text)

    def _toggle_history(self) -> None:
        if self._history.isVisible():
            self._history.hide()
            self._history_button.setText("History")
            self.adjustSize()
            return
        self._history_button.setText("Hide history")
        self._history.show()
        self._load_history()

    def _load_history(self) -> None:
        self._history.clear()
        QListWidgetItem("Loading…", self._history)

        def done(reply: dict[str, Any]) -> None:
            self._history.clear()
            if not reply.get("ok"):
                QListWidgetItem(str(reply.get("error") or "Could not load history"), self._history)
                return
            self._revisions = [row for row in reply.get("revisions", []) if isinstance(row, dict)]
            self._history_uid = self._current_uid
            for row in self._revisions:
                QListWidgetItem(_revision_text(row), self._history)
            if len(self._revisions) < 2:
                QListWidgetItem("No earlier credentials", self._history)
            self._history.setCurrentRow(0)

        self._bridge.request("history", done)

    def _pick_revision(self, item: QListWidgetItem) -> None:
        row = self._history.row(item)
        if row < 0 or row >= len(self._revisions):
            return
        entry = self._revisions[row]

        def done(reply: dict[str, Any]) -> None:
            if not reply.get("ok"):
                self._countdown.setText(str(reply.get("error") or "Could not load that version"))
                return
            label = "" if entry.get("version") == "Current" else _revision_text(entry, short=True)
            self.set_record(reply["record"], revision=label)

        self._bridge.request("revision", done, index=int(entry.get("index", 0)))

    def present(self) -> None:
        saved = self.pos() if self.isVisible() else self._settings.value("panel/pos")
        if not isinstance(saved, QPoint) or not _placed_on_a_screen(saved, self.size()):
            _center_on_pointer_screen(self)
            self._settings.setValue("panel/pos", self.pos())
        elif not self.isVisible():
            self.move(saved)
        self.show()
        self.raise_()

    def moveEvent(self, event) -> None:  # noqa: N802
        if self.isVisible():
            self._settings.setValue("panel/pos", self.pos())
        super().moveEvent(event)

    def showEvent(self, event) -> None:  # noqa: N802
        self._bridge.request("panel", visible=True)
        if not self._delay_asked:
            self._delay_asked = True
            self._bridge.request("key_delay", self._apply_key_delay)
        self._tick.start()
        super().showEvent(event)

    def _save_delay(self) -> None:
        ms = self._delay_box.value()
        if ms == self._delay_sent:
            return
        self._delay_touched = True
        self._delay_sent = ms
        self._bridge.request("key_delay", None, ms=ms)

    def _apply_key_delay(self, reply: dict[str, Any]) -> None:
        if self._delay_touched or not reply.get("ok"):
            return
        ms = reply.get("ms")
        if isinstance(ms, bool) or not isinstance(ms, int):
            return
        self._delay_sent = ms
        for widget in (self._delay_slider, self._delay_box):
            widget.blockSignals(True)
        self._delay_slider.setValue(ms)
        self._delay_box.setValue(ms)
        for widget in (self._delay_slider, self._delay_box):
            widget.blockSignals(False)

    def closeEvent(self, event) -> None:  # noqa: N802
        """The title bar close hides the panel. The open record stays."""
        event.ignore()
        self.hide()

    def hideEvent(self, event) -> None:  # noqa: N802
        self._bridge.request("panel", visible=False)
        self._tick.stop()
        if self._typing_paste:
            QTimer.singleShot(0, self._release_focus)  # so it shows without focus next time
        super().hideEvent(event)

    def _copy(self, entry: QLineEdit) -> None:
        """Put the field on the clipboard so Ctrl+V can reach a prompt that ignores typed keys."""
        text = entry.text()
        if entry is getattr(self, "_url", None):
            text = website_address(text)
        if not text:
            return
        QGuiApplication.clipboard().setText(text)
        self._copied = text
        self._clipboard_clear.start(_CLIPBOARD_CLEAR_MS)

    def _clear_copied(self) -> None:
        clipboard = QGuiApplication.clipboard()
        if clipboard.text() == self._copied:
            clipboard.clear()
        self._copied = ""

    def _fill(self, which: str) -> None:
        def done(reply: dict[str, Any]) -> None:
            if not reply.get("ok"):
                self._countdown.setText(str(reply.get("error") or "Fill failed"))

        self._bridge.request("fill", done, which=which)

    def _refresh_token(self) -> None:
        if not self.has_record or not self.isVisible() or self.editing:
            return

        def done(reply: dict[str, Any]) -> None:
            if reply.get("ok") and reply.get("code"):
                self._token.setText(str(reply["code"]))
                self._countdown.setText(f"Token changes in {reply.get('remaining', '?')}s")

        self._bridge.request("totp", done)


def _user_unit_dir() -> Path:
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return config_home / "systemd" / "user"


def installed_user_units() -> list[str]:
    """Daemon and editor units that are actually installed for this user."""
    unit_dir = _user_unit_dir()
    return [name for name in USER_UNITS if (unit_dir / name).is_file()]


def user_service_command(verb: str, units: list[str]) -> list[str]:
    """systemctl for these user units, started outside the daemon's cgroup.

    The tray icon is a child of the daemon. A systemctl started from that
    process is in the service cgroup, and systemd kills it when the unit
    stops, which can leave the hotkeys down. systemd-run --scope survives that.
    """
    action = ["systemctl", "--user", verb, *units]
    if shutil.which("systemd-run"):
        return ["systemd-run", "--user", "--scope", "--collect", "--", *action]
    return ["systemctl", "--user", "--no-block", verb, *units]


def _service_is_installed() -> bool:
    """True when Work Shortcuts runs as a systemd user service."""
    if sys.platform == "win32" or not shutil.which("systemctl"):
        return False
    return (_user_unit_dir() / SERVICE_UNIT).is_file()


def launch_user_restart(units: list[str]) -> None:
    """Restart these user units from outside the service cgroup."""
    subprocess.Popen(
        user_service_command("restart", units),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _keeper_service_installed() -> bool:
    """True when Keeper Fill has its own systemd user service."""
    if sys.platform == "win32" or not shutil.which("systemctl"):
        return False
    return (_user_unit_dir() / KEEPER_UNIT).is_file()


# Ends the Keeper daemon and keeper.ahk. Leaves Work Shortcuts and its editor running.
_QUIT_KEEPER = (
    "import os, subprocess, sys, time\n"
    "pid, script = sys.argv[1:3]\n"
    "time.sleep(1)\n"
    "subprocess.run(['taskkill', '/PID', pid, '/T', '/F'], capture_output=True)\n"
    "if script:\n"
    "    safe = script.replace(chr(39), chr(39) + chr(39))\n"
    "    ps = (\"Get-CimInstance Win32_Process | Where-Object { $c = $_.CommandLine; \"\n"
    "          \"$c -and $_.ProcessId -ne %d -and $c.Contains('\" + safe + \"') } | \"\n"
    "          \"ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }\")\n"
    "    subprocess.run(['powershell', '-NoProfile', '-Command', ps % os.getpid()], "
    "capture_output=True, creationflags=0x08000000)\n"
)


class KeeperApp:
    def __init__(self, app: QApplication) -> None:
        self.app = app
        self.bridge = Bridge()
        self.bridge.on_command = self._command
        self.bridge.closed.connect(app.quit)
        self.panel = PanelWindow(self.bridge)
        self.search = SearchWindow(self.bridge, self.show_record, self.new_record)
        # One paste text for both windows; the panel's box is the one that tells the daemon.
        self.search.paste.textEdited.connect(self.panel._paste.setText)
        self.search.paste_use.clicked.connect(lambda checked: self.panel._paste_use.setChecked(checked))
        self.search.paste_use.clicked.connect(lambda checked: self.bridge.request("paste_mode", use_box=checked))
        self.panel._paste_use.clicked.connect(lambda checked: self.search.paste_use.setChecked(checked))
        self.panel._paste.textEdited.connect(self.search.paste.setText)
        self._notice_token: Any = None
        self._setup_proc: subprocess.Popen | None = None
        self._prefs = QSettings("workshortcuts", "keeper-fill")
        self._update_signals = _UpdateSignals()
        self._update_signals.checked.connect(self._update_checked)
        self._update_signals.updated.connect(self._update_done)
        self._update_busy = False
        self._update_status: updatecheck.UpdateStatus | None = None
        self._update_now: QAction | None = None
        self._update_timer = QTimer()
        self._update_timer.timeout.connect(self._scheduled_update_check)
        self.tray = self._make_tray()
        self._request_active_sync()

    def _request_active_sync(self) -> None:
        """Pull the daemon's loaded credential after start or Qt reconnect."""
        self.bridge.request("active", self._on_active_sync)

    def _on_active_sync(self, reply: dict[str, Any]) -> None:
        record = reply.get("record") if reply.get("ok") else None
        if isinstance(record, dict) and record.get("uid"):
            self.panel.set_record(record)  # restore has_record; stay hidden

    def _make_tray(self) -> QSystemTrayIcon | None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            # The bar publishes its tray a moment after login. One check then
            # misses it for the whole session, on Hyprland as well as Windows.
            if getattr(self, "_tray_wait", 0) <= 15:
                self._tray_wait = getattr(self, "_tray_wait", 0) + 1
                if self._tray_wait == 1:
                    print(
                        "Keeper Fill tray is not available yet; waiting for the status bar",
                        file=sys.stderr,
                        flush=True,
                    )
                QTimer.singleShot(2000, self._retry_tray)
            else:
                print("Keeper Fill tray never became available", file=sys.stderr, flush=True)
            return None
        tray = QSystemTrayIcon(_tray_icon())
        tray.setToolTip("Keeper Fill")
        menu = QMenu()
        menu.addAction("Search vault…", self.show_search)
        menu.addAction("New record…", self.new_record)
        menu.addAction("Show fill panel", self.show_panel)
        menu.addAction("Sign in to Keeper", lambda: self.bridge.request("login"))
        menu.addAction("Keeper setup…", self.open_setup)
        menu.addSeparator()
        if sys.platform == "win32":
            menu.addAction("Restart Keeper Fill", self._restart_windows)
        elif _keeper_service_installed():
            menu.addAction("Restart Keeper Fill", self.restart_service)
        if updatecheck.available():  # an install or a git checkout with an upstream
            toggle = menu.addAction("Check for updates")
            toggle.setCheckable(True)
            toggle.setChecked(self._updates_enabled())
            toggle.toggled.connect(self._set_updates_enabled)
            menu.addAction("Check for updates now", lambda: self.check_for_updates(manual=True))
            self._update_now = menu.addAction("Update now", self.update_now)
            self._update_now.setVisible(False)
            self._apply_update_schedule()
        enabled = menu.addAction("SC Tool Launcher enabled")
        enabled.setCheckable(True)
        enabled.toggled.connect(self._set_sc_tool_launcher_enabled)
        self._sc_launcher_enabled_action = enabled
        open_launcher = menu.addAction("SC Tool Launcher", self.toggle_sc_tool_launcher)
        self._sc_launcher_action = open_launcher
        self._refresh_sc_tool_launcher_menu()
        menu.aboutToShow.connect(self._refresh_sc_tool_launcher_menu)
        menu.addAction("Work Shortcuts settings", lambda: QDesktopServices.openUrl(QUrl(SETTINGS_URL)))
        menu.addAction("Hide tray icon", self.app.quit)
        menu.addAction("Quit", self.quit_everything)
        tray.setContextMenu(menu)
        tray.activated.connect(self._tray_clicked)
        tray.messageClicked.connect(self._notice_clicked)
        tray.show()
        self._menu = menu
        if sys.platform == "win32":
            for delay in (1000, 3000, 8000):  # a login start can show the icon before the taskbar is ready to keep it
                QTimer.singleShot(delay, tray.show)
        return tray

    def _retry_tray(self) -> None:
        if self.tray is None:
            self.tray = self._make_tray()
        elif self.tray is not None:
            self.tray.show()

    def _show_notice(self, title: str, body: str, token: Any) -> None:
        if self.tray is None:
            return
        self._notice_token = token
        self.tray.showMessage(title, body, QSystemTrayIcon.Information, 15000)

    def _notice_clicked(self) -> None:
        if self._notice_token is not None:
            self.bridge.request("clicked", token=self._notice_token)
            self._notice_token = None

    def _tray_clicked(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason == QSystemTrayIcon.Trigger:
            self.show_panel()

    def show_search(self) -> None:
        """Search opens over the fill panel. The panel stays until a result is chosen."""
        self.search.present()

    def toggle_search(self) -> None:
        """K hides the search window when it is open, and brings the same search back otherwise."""
        if self.search.isVisible():
            self.search.hide()
            return
        self.show_search()

    def show_panel(self) -> None:
        if self.panel.has_record:
            self.panel.present()
        else:
            self.show_search()

    def toggle_panel(self) -> None:
        """Hide the fill panel, or bring it back. The open record stays."""
        if self.panel.isVisible():
            self.panel.hide()
            return
        self.show_panel()

    def toggle_sc_tool_launcher(self) -> None:
        """Show or hide SC Tool Launcher, matching Ctrl+Alt+Shift+S on this OS."""
        try:
            from .launcher_toggle import is_launcher_enabled, toggle_sc_tool_launcher as toggle

            if not is_launcher_enabled():
                return
            toggle(notify=lambda title, body: self._show_notice(title, body, None))
        except Exception as exc:
            log.exception("SC Tool Launcher tray toggle failed")
            self._show_notice("SC Tool Launcher", f"Could not toggle the launcher ({exc}).", None)

    def _sc_tool_launcher_enabled(self) -> bool:
        from .launcher_toggle import is_launcher_enabled

        return is_launcher_enabled()

    def _set_sc_tool_launcher_enabled(self, on: bool) -> None:
        try:
            from .launcher_toggle import set_sc_tool_launcher_enabled

            set_sc_tool_launcher_enabled(
                on,
                notify=lambda title, body: self._show_notice(title, body, None),
            )
        except Exception as exc:
            log.exception("SC Tool Launcher enable/disable failed")
            self._show_notice("SC Tool Launcher", f"Could not change launcher state ({exc}).", None)
        self._refresh_sc_tool_launcher_menu()

    def _refresh_sc_tool_launcher_menu(self) -> None:
        """Sync the checkmark and grey out open/hide when the launcher is disabled."""
        enabled = self._sc_tool_launcher_enabled()
        action = getattr(self, "_sc_launcher_enabled_action", None)
        if action is not None:
            action.blockSignals(True)
            action.setChecked(enabled)
            action.blockSignals(False)
        open_action = getattr(self, "_sc_launcher_action", None)
        if open_action is not None:
            open_action.setEnabled(enabled)

    def show_record(self, record: dict[str, Any]) -> None:
        if self.panel.editing:
            self.panel.warn("Finish or cancel the edit before opening another record")
            self.panel.present()
            return
        self.panel.set_record(record)
        self.panel.present()

    def new_record(self) -> None:
        if self.panel.editing:
            self.panel.present()
            return
        self.panel.begin_new()

    def restart_service(self) -> None:
        """Restart Keeper Fill. This window goes down with it and comes back with it."""
        try:
            launch_user_restart([KEEPER_UNIT])
        except OSError:
            self._show_notice("Keeper Fill", "Could not restart.", None)

    def _restart_after_update(self) -> None:
        """An update changes both apps, so both come back on the new code."""
        if sys.platform == "win32":
            self._restart_windows(shortcuts_too=True)
            return
        units = [
            name for name in (KEEPER_UNIT, SERVICE_UNIT, GUI_UNIT)
            if (_user_unit_dir() / name).is_file()
        ]
        try:
            launch_user_restart(units or [KEEPER_UNIT])
        except OSError:
            self._undo_update()
            self._show_notice("Keeper Fill", "Could not restart. The update was undone.", None)

    def _updates_enabled(self) -> bool:
        raw = self._prefs.value("updates/enabled")
        return raw is None or str(raw).lower() != "false"

    def _set_updates_enabled(self, on: bool) -> None:
        self._prefs.setValue("updates/enabled", on)
        self._apply_update_schedule()

    def _apply_update_schedule(self) -> None:
        if not self._updates_enabled():
            self._update_timer.stop()
        elif not self._update_timer.isActive():
            self._update_timer.start(UPDATE_CHECK_EVERY_MS)
            QTimer.singleShot(UPDATE_FIRST_CHECK_MS, self._scheduled_update_check)

    def _scheduled_update_check(self) -> None:
        if self._updates_enabled():
            self.check_for_updates()

    def check_for_updates(self, manual: bool = False) -> None:
        """Fetch in the background; a result is announced once per new upstream commit unless asked for."""
        if self._update_busy:
            return
        self._update_busy = True

        def work() -> None:
            try:
                result: Any = updatecheck.check()
            except updatecheck.UpdateError as exc:
                result = str(exc)
            except Exception as exc:
                result = f"Update check failed ({type(exc).__name__})"
            self._update_signals.checked.emit(result, manual)

        threading.Thread(target=work, name="update-check", daemon=True).start()

    def _update_checked(self, result: Any, manual: bool) -> None:
        self._update_busy = False
        if isinstance(result, str):
            if manual:
                self._show_notice("Keeper Fill updates", f"Could not check for updates: {result}", None)
            return
        self._update_status = result
        if self._update_now is not None:
            self._update_now.setVisible(bool(result.behind))
            self._update_now.setText(f"Update now ({result.behind} new)")
        if not result.behind:
            if manual:
                self._show_notice("Keeper Fill updates", "You have the latest version.", None)
            return
        if manual or self._prefs.value("updates/notified") != result.head:
            self._prefs.setValue("updates/notified", result.head)
            plural = "change" if result.behind == 1 else "changes"
            newest = f": {result.subjects[0]}" if result.subjects else ""
            by_hand = " This copy has its own changes too, so updating may need git by hand." if result.ahead else ""
            self._show_notice(
                "Keeper Fill update available",
                f"{result.behind} new {plural}{newest}. Choose Update now in the tray menu.{by_hand}",
                None,
            )

    def update_now(self) -> None:
        # The tray menu's mouse release would otherwise dismiss this dialog at once.
        QTimer.singleShot(0, self._confirm_update)

    def _confirm_update(self) -> None:
        status = self._update_status
        if self._update_busy or status is None or not status.behind:
            return
        plural = "change" if status.behind == 1 else "changes"
        answer = QMessageBox.question(
            None,
            "Update Keeper Fill",
            f"Install {status.behind} new {plural} and restart Keeper Fill?",
            QMessageBox.Yes | QMessageBox.Cancel,
            QMessageBox.Cancel,
        )
        if answer != QMessageBox.Yes:
            return
        self._update_busy = True

        def work() -> None:
            try:
                result: Any = updatecheck.apply()
            except updatecheck.UpdateError as exc:
                result = str(exc)
            except Exception as exc:
                result = f"Update failed ({type(exc).__name__})"
            self._update_signals.updated.emit(result)

        threading.Thread(target=work, name="update-apply", daemon=True).start()

    def _update_done(self, result: Any) -> None:
        self._update_busy = False
        if isinstance(result, str):
            print(f"keeper fill update: {result}", file=sys.stderr, flush=True)
            self._show_notice("Keeper Fill update", result, None)
            QTimer.singleShot(0, lambda: QMessageBox.warning(None, "Keeper Fill update", result))
            return
        self._update_status = None
        if self._update_now is not None:
            self._update_now.setVisible(False)
        if not result:
            self._show_notice("Keeper Fill update", "You already have the latest version.", None)
            return
        if sys.platform == "win32" or _keeper_service_installed() or _service_is_installed():
            self._show_notice("Keeper Fill updated", "Restarting Keeper Fill and Work Shortcuts.", None)
            QTimer.singleShot(2000, self._restart_after_update)
        else:
            self._show_notice("Keeper Fill updated", "Restart Keeper Fill to use the new version.", None)

    def quit_everything(self) -> None:
        """Stop Keeper Fill. Hide only closes this icon. Work Shortcuts keeps running."""
        if sys.platform == "win32":
            self._quit_windows()
            return
        if _keeper_service_installed():
            try:
                subprocess.Popen(
                    user_service_command("stop", [KEEPER_UNIT]),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except OSError:
                self._show_notice("Keeper Fill", "Could not stop Keeper Fill.", None)
            return
        self._show_notice("Keeper Fill", "Stop the terminal that started Keeper Fill.", None)

    def _quit_windows(self) -> None:
        from .paths import REPO_ROOT

        try:
            subprocess.Popen(
                [sys.executable, "-c", _QUIT_KEEPER, str(os.getppid()), str(REPO_ROOT / "keeper.ahk")],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=0x08000008,  # DETACHED_PROCESS | CREATE_NO_WINDOW
            )
        except OSError:
            self._show_notice("Keeper Fill", "Could not quit. End keeper.ahk from the task manager.", None)

    def _restart_windows(self, shortcuts_too: bool = False) -> None:
        """End this Keeper Fill process and start keeper.ahk again. Work Shortcuts stays up unless an update asks."""
        from .paths import LINUX_ROOT, REPO_ROOT

        try:
            ahk, shortcuts = updatecheck.windows_shortcuts()
            flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if shortcuts_too and updatecheck.pending_release():
                env = os.environ.copy()
                env["PYTHONPATH"] = str(LINUX_ROOT) + (
                    os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
                )
                subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        "import sys\n"
                        "from workshortcuts.updatecheck import finish_windows_release\n"
                        "finish_windows_release(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])",
                        str(os.getppid()),
                        ahk,
                        str(REPO_ROOT / "keeper.ahk"),
                        shortcuts,
                    ],
                    cwd=os.environ.get("TEMP") or None,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                )
                return
            subprocess.Popen(
                updatecheck.windows_restart_command(
                    os.getppid(), str(LINUX_ROOT), ahk, str(REPO_ROOT / "keeper.ahk")
                ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            if shortcuts_too and ahk and shortcuts:
                subprocess.Popen(
                    [ahk, "/restart", shortcuts],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                )
        except OSError:
            if shortcuts_too:
                self._undo_update()
            self._show_notice("Keeper Fill", "Could not restart. Close Keeper Fill and start it again.", None)

    def _undo_update(self) -> None:
        try:
            updatecheck.rollback()
        except updatecheck.UpdateError:
            log.warning("Could not undo the update", exc_info=True)

    def open_setup(self) -> None:
        """The first-run setup window, in its own process: it installs packages and signs in, which
        this process must not do. One at a time."""
        if self._setup_proc is not None and self._setup_proc.poll() is None:
            return
        from .paths import LINUX_ROOT

        env = os.environ.copy()
        env["PYTHONPATH"] = str(LINUX_ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        try:
            self._setup_proc = subprocess.Popen(
                [sys.executable, "-m", "workshortcuts.keeper_setup", "window"],
                cwd=str(LINUX_ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            self._show_notice("Keeper setup", "Could not open the setup window.", None)

    def _command(self, payload: dict[str, Any]) -> None:
        cmd = payload.get("cmd")
        if cmd == "setup":
            self.open_setup()
        elif cmd == "search":
            self.toggle_search()
        elif cmd == "show_search":
            self.show_search()
        elif cmd == "record" and isinstance(payload.get("record"), dict):
            self.show_record(payload["record"])
        elif cmd == "panel":
            self.show_panel()
        elif cmd == "toggle":
            self.toggle_panel()
        elif cmd == "clear":
            self.panel.clear_record()
        elif cmd == "notice":
            self._show_notice(str(payload.get("title") or ""), str(payload.get("body") or ""), payload.get("token"))


def _gsettings_prefers_dark() -> bool:
    """GNOME and Hyprland record the choice here. Fedora KDE usually does not."""
    try:
        done = subprocess.run(
            ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
            capture_output=True,
            text=True,
            timeout=2,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "prefer-dark" in done.stdout


def _kde_text_prefers_dark(text: str) -> bool:
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(("ColorScheme=", "LookAndFeelPackage=")):
            if "dark" in line.split("=", 1)[1].lower():
                return True
    return False


def _kde_prefers_dark() -> bool:
    """Plasma stores Breeze Dark in kdeglobals, which is what Fedora / KDE uses."""
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    for path in (config_home / "kdeglobals", config_home / "kdedefaults" / "kdeglobals"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _kde_text_prefers_dark(text):
            return True
    return False


def _desktop_prefers_dark() -> bool:
    """True when the desktop asked for a dark theme.

    Qt's own scheme stays Light on Hyprland, and on Fedora it can stay Light when the
    KDE platform theme did not load. The desktop setting is checked in either case.
    """
    if QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark:
        return True
    return _gsettings_prefers_dark() or _kde_prefers_dark()


def main() -> int:
    app = QApplication(sys.argv)
    # Leave a theme that is already dark alone, so KDE's Breeze colors stay as they are.
    if _desktop_prefers_dark() and app.styleHints().colorScheme() != Qt.ColorScheme.Dark:
        app.styleHints().setColorScheme(Qt.ColorScheme.Dark)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName("Keeper Fill")
    # Qt 6.12 will not register with the desktop portal without this.
    # The installed entry is ~/.local/share/applications/keeper-fill.desktop.
    app.setDesktopFileName("keeper-fill")
    app.setWindowIcon(_tray_icon())
    keeper = KeeperApp(app)  # noqa: F841 - keeps windows and the tray alive
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
