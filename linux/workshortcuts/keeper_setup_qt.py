"""The Keeper Fill Setup window (Qt): packages, Keeper email, and sign-in in one place.

Each step turns green when done. "Set up Keeper Fill" does the next step that is not done,
and carries on to the following ones, so a new user only has to click it and then follow the
instructions that appear in the box (browser, phone). Nothing secret is shown or logged.
"""

from __future__ import annotations

import html
import re
import shutil
import subprocess
import sys
import threading
from typing import Any, Callable

from PySide6.QtCore import QDir, QLockFile, QObject, Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from . import keeper_setup
from .config import keeper_email

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_GREEN = "color: #2e7d32;"
_RED = "color: #b00020;"
_GREY = "color: #666666;"
_INTRO = (
    "Keeper Fill types logins from your Keeper vault into any window. "
    "Click <b>Set up Keeper Fill</b> and follow the instructions below; each step turns green when it is done."
)
_SIGN_IN_STEPS = (
    "<b>What will happen when you sign in</b><br>"
    "1. Your browser opens. Sign in with your company login, then click <b>Copy login token</b>.<br>"
    "2. Approve the <b>newest</b> push on your phone. Ignore older ones from earlier attempts.<br>"
    "3. On a new computer, Keeper also asks you to approve the device. The instructions will appear here."
)
_READY = "<b>Keeper Fill is ready.</b> Press Ctrl+Alt+Shift+K to search your vault, from any window."


class RealBackend:
    """What the window does for real. Tests swap this for a fake."""

    def status(self, config) -> dict[str, Any]:
        missing = keeper_setup.missing_packages()
        return {
            "missing": missing,
            "email": keeper_email(config),
            "signed_in": not missing and keeper_setup.signed_in(),
        }

    def install(self, missing: list[str], on_line: Callable[[str], None]) -> bool:
        return keeper_setup.install_packages(missing, on_line)

    def sign_in(self, email: str, on_notice, on_line) -> tuple[bool, str]:
        from .keeperworker import run_login

        return run_login(email, on_notice=on_notice, on_line=on_line)

    def finish(self) -> None:
        """Let a running daemon pick up the new session. Does nothing if it is not running."""
        if shutil.which("systemctl"):
            try:
                subprocess.run(
                    ["systemctl", "--user", "try-restart", "workshortcuts.service"],
                    timeout=20,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                )
            except (OSError, subprocess.SubprocessError):
                pass


class _Events(QObject):
    log = Signal(str)
    guide = Signal(str)
    finished = Signal(str, bool, str)  # which step, ok, message


class SetupWindow(QWidget):
    def __init__(self, config, backend: Any | None = None) -> None:
        super().__init__()
        self._config = config
        self._backend = backend or RealBackend()
        self._busy = ""
        self._chain = False  # "Set up Keeper Fill" carries on to the next step
        self._state: dict[str, Any] = {}
        self._events = _Events()
        self._events.log.connect(self._append_log)
        self._events.guide.connect(self._set_guide)
        self._events.finished.connect(self._step_finished)

        self.setWindowTitle("Keeper Fill Setup")
        self.setMinimumWidth(620)
        layout = QVBoxLayout(self)

        intro = QLabel(_INTRO)
        intro.setWordWrap(True)
        layout.addWidget(intro)

        self.setup_button = QPushButton("Set up Keeper Fill")
        self.setup_button.setDefault(True)
        self.setup_button.setMinimumHeight(36)
        self.setup_button.clicked.connect(self.run_next)
        layout.addWidget(self.setup_button)

        grid = QGridLayout()
        grid.setColumnStretch(1, 1)
        self._status: dict[str, QLabel] = {}
        self._buttons: dict[str, QPushButton] = {}
        rows = (
            ("packages", "1. Keeper packages", "Install packages", self.install),
            ("email", "2. Keeper email", "Save email", self.save_email),
            ("signin", "3. Sign in to Keeper", "Sign in", self.sign_in),
        )
        for row, (name, label, button_text, action) in enumerate(rows):
            title = QLabel(f"<b>{label}</b>")
            grid.addWidget(title, row, 0)
            if name == "email":
                holder = QWidget()
                inner = QVBoxLayout(holder)
                inner.setContentsMargins(0, 0, 0, 0)
                self.email_edit = QLineEdit()
                self.email_edit.setPlaceholderText("you@company.com")
                self.email_edit.textChanged.connect(lambda _text: self._update_buttons())
                self.email_edit.returnPressed.connect(self.save_email)
                inner.addWidget(self.email_edit)
                status = QLabel("")
                inner.addWidget(status)
                grid.addWidget(holder, row, 1)
            else:
                status = QLabel("")
                grid.addWidget(status, row, 1)
            self._status[name] = status
            button = QPushButton(button_text)
            button.clicked.connect(action)
            grid.addWidget(button, row, 2)
            self._buttons[name] = button
        layout.addLayout(grid)

        self.guide = QLabel(_SIGN_IN_STEPS)
        self.guide.setWordWrap(True)
        self.guide.setTextFormat(Qt.RichText)
        self.guide.setFrameShape(QFrame.StyledPanel)
        self.guide.setMargin(10)
        self.guide.setMinimumHeight(110)
        self.guide.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        layout.addWidget(self.guide)

        self.details_toggle = QCheckBox("Show details")
        self.details_toggle.toggled.connect(self._toggle_details)
        layout.addWidget(self.details_toggle)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMaximumBlockCount(500)
        self.details.setMinimumHeight(140)
        self.details.hide()
        layout.addWidget(self.details)

        self.prompt = QCheckBox("Open this window at startup until setup is done")
        self.prompt.setChecked(self._config.get_int("Keeper", "setup_prompt", 1) != 0)
        self.prompt.toggled.connect(self._save_prompt)
        layout.addWidget(self.prompt)

        footer = QHBoxLayout()
        again = QPushButton("Check again")
        again.clicked.connect(self.refresh)
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        footer.addWidget(again)
        footer.addStretch(1)
        footer.addWidget(close)
        layout.addLayout(footer)

        self.email_edit.setText(keeper_email(self._config))
        self.refresh()

    # ----- state

    def refresh(self) -> None:
        self._state = self._backend.status(self._config)
        missing = self._state["missing"]
        packages_ok = not missing
        self._mark("packages", packages_ok, "Installed", f"Missing: {', '.join(missing)}")
        saved = self._state["email"]
        self._mark("email", bool(saved), f"Saved: {saved}", "Enter the email you sign in to Keeper with")
        signed_in = bool(self._state["signed_in"])
        if self._busy == "signin":
            self._status["signin"].setText("Signing in… follow the instructions below")
            self._status["signin"].setStyleSheet(_GREY)
        else:
            self._mark("signin", signed_in, "Signed in", "Not signed in")
        if signed_in and packages_ok and saved:
            self.guide.setText(_READY)
        self._update_buttons()

    def _mark(self, name: str, done: bool, done_text: str, todo_text: str) -> None:
        label = self._status[name]
        label.setText(("✔ " if done else "") + (done_text if done else todo_text))
        label.setStyleSheet(_GREEN if done else _RED)

    def _valid_email(self) -> bool:
        return bool(_EMAIL.match(self.email_edit.text().strip()))

    def _update_buttons(self) -> None:
        if not self._state:
            return
        idle = not self._busy
        packages_ok = not self._state["missing"]
        saved = bool(self._state["email"])
        signed_in = bool(self._state["signed_in"])
        everything = packages_ok and saved and signed_in
        self._buttons["packages"].setEnabled(idle and not packages_ok)
        self._buttons["email"].setEnabled(idle and self._valid_email() and self.email_edit.text().strip() != self._state["email"])
        # Stays on when signed in: Keeper can end a saved session that still looks valid here.
        self._buttons["signin"].setEnabled(idle and packages_ok and saved)
        self.setup_button.setEnabled(idle and not everything)
        self.setup_button.setText("All set" if everything else "Set up Keeper Fill")

    # ----- steps

    def run_next(self) -> None:
        """Do the next step that is not done, and carry on after it finishes."""
        if self._busy:
            return
        self._chain = True
        self._continue()

    def _continue(self) -> None:
        self.refresh()
        if self._state["missing"]:
            self.install()
        elif not self._state["email"]:
            if self._valid_email():
                self.save_email()
            else:
                self._chain = False
                self._set_guide("Type your Keeper email in step 2, then click <b>Set up Keeper Fill</b> again.")
                self.email_edit.setFocus()
        elif not self._state["signed_in"]:
            self.sign_in()
        else:
            self._chain = False

    def install(self) -> None:
        if self._busy:
            return
        missing = list(self._state["missing"])
        if not missing:
            return
        self._busy = "packages"
        self._status["packages"].setText("Installing… this can take a minute")
        self._status["packages"].setStyleSheet(_GREY)
        self._set_guide("Installing the Keeper packages. Nothing to do here; this can take a minute or two.")
        self._update_buttons()
        events = self._events

        def work() -> None:
            ok = False
            try:
                ok = self._backend.install(missing, events.log.emit)
            except Exception as exc:  # shown to the user, never silently dropped
                events.log.emit(f"Install failed: {exc}")
            events.finished.emit("packages", ok, "" if ok else "The packages did not install. Open Show details to see why.")

        threading.Thread(target=work, name="keeper-setup-install", daemon=True).start()

    def save_email(self) -> None:
        email = self.email_edit.text().strip()
        if not _EMAIL.match(email):
            self._set_guide("Enter the email you sign in to Keeper with, for example you@company.com.")
            self.email_edit.setFocus()
            return
        self._config.set_value("Keeper", "email", email)
        self.refresh()
        if self._chain:
            self._continue()

    def sign_in(self) -> None:
        if self._busy:
            return
        if not self._valid_email() and not self._state.get("email"):
            self.save_email()
            return
        email = self._state.get("email") or self.email_edit.text().strip()
        self._busy = "signin"
        self._set_guide(_SIGN_IN_STEPS)
        self._append_log("Starting the Keeper sign-in")
        self.refresh()
        events = self._events

        def on_notice(title: str, body: str) -> None:
            events.log.emit(f"{title}: {body}")
            events.guide.emit(html.escape(keeper_setup.describe_notice(title, body)).replace("\n", "<br>"))

        def on_line(line: str) -> None:
            events.log.emit(line)
            meaning = keeper_setup.describe(line)
            if meaning:
                events.guide.emit(meaning)

        def work() -> None:
            try:
                ok, message = self._backend.sign_in(email, on_notice, on_line)
            except Exception as exc:
                ok, message = False, f"Sign-in failed ({type(exc).__name__})."
            if ok:
                try:
                    self._backend.finish()
                except Exception:
                    pass
            events.finished.emit("signin", ok, message)

        threading.Thread(target=work, name="keeper-setup-signin", daemon=True).start()

    def _step_finished(self, step: str, ok: bool, message: str) -> None:
        self._busy = ""
        self.refresh()
        if not ok:
            self._append_log(f"{'Sign-in' if step == 'signin' else 'Install'} did not finish: {message}")
            self._chain = False
            if step == "signin":
                self._set_guide(
                    f"<b>Sign-in did not finish.</b> {html.escape(message)}<br>"
                    "Click <b>Set up Keeper Fill</b> to try again. Approvals you already gave are kept."
                )
            else:
                self._set_guide(f"<b>That step did not finish.</b> {html.escape(message)}")
            self.details_toggle.setChecked(True)
            return
        if step == "signin":
            self._chain = False
            self.guide.setText(_READY)
            return
        if self._chain:
            self._continue()

    # ----- small things

    def _set_guide(self, text: str) -> None:
        self.guide.setText(text)

    def _append_log(self, line: str) -> None:
        self.details.appendPlainText(line)

    def _toggle_details(self, shown: bool) -> None:
        self.details.setVisible(shown)
        self.adjustSize()

    def _save_prompt(self, on: bool) -> None:
        self._config.set_value("Keeper", "setup_prompt", "1" if on else "0")


def run_window(config) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("Keeper Fill Setup")
    # One window at a time: the daemon, the tray menu, and the install script can all ask for it,
    # and two sign-ins at once confuse Keeper's device approval.
    lock = QLockFile(QDir.tempPath() + "/workshortcuts-keeper-setup.lock")
    lock.setStaleLockTime(0)  # never expires by age; a lock left by a crashed window is still taken over
    if not lock.tryLock(0):
        print("The Keeper Fill Setup window is already open.")
        return 0
    window = SetupWindow(config)
    window.show()
    window.raise_()
    window.activateWindow()
    return app.exec()
