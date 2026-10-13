import os
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from workshortcuts import keeper_setup
from workshortcuts.config import Config, keeper_email

try:
    from PySide6.QtWidgets import QApplication

    from workshortcuts import keeper_setup_qt
except ImportError:  # the window needs PySide6; the rest of the setup logic does not
    keeper_setup_qt = None


def _config(text="[Keeper]\n"):
    path = Path(tempfile.mkdtemp()) / "config.ini"
    path.write_text(text, encoding="utf-8")
    return Config(path)


def test_installs_are_pinned_below_an_untested_commander_major():
    assert "<19" in keeper_setup.PIP_SPECS["keepercommander"]
    assert set(keeper_setup.PIP_SPECS) == set(keeper_setup.PACKAGES.values())


def test_setup_is_needed_until_packages_email_and_session_exist():
    config = _config()
    with mock.patch.object(keeper_setup, "missing_packages", return_value=["keepersdk"]):
        assert keeper_setup.needs_setup(config)
    with mock.patch.object(keeper_setup, "missing_packages", return_value=[]):
        assert keeper_setup.needs_setup(config)  # no email
        config.set_value("Keeper", "email", "ada@example.com")
        with mock.patch.object(keeper_setup, "_session", return_value={}):
            assert keeper_setup.needs_setup(config)
        with mock.patch.object(keeper_setup, "_session", return_value={"user": "ada@example.com", "device_token": "x"}):
            assert not keeper_setup.needs_setup(config)  # an expired session is the tray's sign-in, not setup


def test_setup_prompt_zero_silences_the_window():
    config = _config("[Keeper]\nsetup_prompt=0\n")
    with mock.patch.object(keeper_setup, "missing_packages", return_value=["keepersdk"]):
        assert not keeper_setup.needs_setup(config)


def test_progress_lines_become_plain_guidance():
    assert "phone" in keeper_setup.describe("Keeper offers these two-factor methods: duo")
    assert "Copy login token" in keeper_setup.describe("Keeper rejected the login token (bad)")
    assert keeper_setup.describe("Device approval is not finished yet (x)") is None
    assert "Admin Console" in keeper_setup.describe_notice("Keeper", "Approve this device in the Keeper app.")


class _Fake:
    def __init__(self, missing=("keepersdk",), email="", signed_in=False, sign_in_ok=True):
        self.state = {"missing": list(missing), "email": email, "signed_in": signed_in}
        self.sign_in_ok = sign_in_ok
        self.calls = []

    def status(self, config):
        return {**self.state, "email": keeper_email(config)}

    def install(self, missing, on_line):
        self.calls.append("install")
        on_line("Successfully installed")
        self.state["missing"] = []
        return True

    def sign_in(self, email, on_notice, on_line):
        self.calls.append(f"sign_in {email}")
        on_line("Keeper offers these two-factor methods: duo")
        on_notice("Keeper", "Approve this device in the Keeper app.")
        if self.sign_in_ok:
            self.state["signed_in"] = True
        return self.sign_in_ok, "" if self.sign_in_ok else "Timed out."

    def finish(self):
        self.calls.append("finish")


def _wait(app, condition, seconds=5):
    deadline = time.time() + seconds
    while time.time() < deadline and not condition():
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()
    assert condition()


def _window(backend, config=None):
    app = QApplication.instance() or QApplication([])
    return app, keeper_setup_qt.SetupWindow(config or _config(), backend)


def test_window_runs_every_step_and_pauses_for_the_email():
    if keeper_setup_qt is None:
        return
    fake = _Fake()
    app, window = _window(fake)
    window.run_next()
    _wait(app, lambda: not window._busy and fake.calls == ["install"])
    assert "Type your Keeper email" in window.guide.text()
    window.email_edit.setText("ada@example.com")
    window.run_next()
    _wait(app, lambda: "finish" in fake.calls and not window._busy)
    assert fake.calls == ["install", "sign_in ada@example.com", "finish"]
    assert "ready" in window.guide.text()
    assert not window.setup_button.isEnabled()
    assert window._config.get("Keeper", "email") == "ada@example.com"


def test_failed_sign_in_says_why_and_allows_a_retry():
    if keeper_setup_qt is None:
        return
    fake = _Fake(missing=(), email="ada@example.com")
    fake.sign_in_ok = False
    app, window = _window(fake, _config("[Keeper]\nemail=ada@example.com\n"))
    window.sign_in()
    _wait(app, lambda: not window._busy)
    text = window.guide.text()
    assert "Sign-in did not finish" in text and "Timed out." in text
    assert window.setup_button.isEnabled()  # can try again
    assert "Approve this device" in window.details.toPlainText()


def test_sign_in_stays_available_when_the_saved_session_looks_valid():
    if keeper_setup_qt is None:
        return
    fake = _Fake(missing=(), email="ada@example.com", signed_in=True)
    app, window = _window(fake, _config("[Keeper]\nemail=ada@example.com\n"))
    assert window._buttons["signin"].isEnabled()  # Keeper may have ended the session anyway
    window._buttons["signin"].click()
    _wait(app, lambda: not window._busy)
    assert fake.calls[0] == "sign_in ada@example.com"


def test_window_rejects_a_bad_email_and_saves_the_startup_choice():
    if keeper_setup_qt is None:
        return
    app, window = _window(_Fake(missing=()))
    window.email_edit.setText("not-an-email")
    assert not window._buttons["email"].isEnabled()
    window.save_email()
    assert window._config.get("Keeper", "email") == ""
    window.prompt.setChecked(False)
    assert window._config.get("Keeper", "setup_prompt") == "0"


def test_pip_is_told_to_install_into_the_user_site_on_a_managed_python():
    for managed, expected in ((True, True), (False, False)):
        started = []

        class _Proc:
            stdout = iter(())

            def wait(self):
                return 0

        def fake_popen(command, **_kwargs):
            started.append(command)
            return _Proc()

        with mock.patch.object(keeper_setup, "_externally_managed", return_value=managed), \
                mock.patch.object(keeper_setup.subprocess, "Popen", fake_popen), \
                mock.patch.object(keeper_setup, "missing_packages", return_value=[]):
            assert keeper_setup.install_packages(["keepersdk"]) is True
        assert ("--break-system-packages" in started[0]) is expected
        assert "--user" in started[0] and any(arg.startswith("keepersdk") for arg in started[0])


def test_a_user_site_folder_created_by_the_install_is_picked_up_without_a_restart():
    import tempfile

    folder = os.path.join(tempfile.mkdtemp(), "site-packages")

    class _Proc:
        stdout = iter(())

        def wait(self):
            os.makedirs(folder)  # pip creates the user site folder on a fresh machine
            return 0

    try:
        with mock.patch.object(keeper_setup.site, "getusersitepackages", return_value=folder), \
                mock.patch.object(keeper_setup.subprocess, "Popen", lambda *_a, **_k: _Proc()), \
                mock.patch.object(keeper_setup, "_externally_managed", return_value=False):
            keeper_setup.install_packages(["keepersdk"])
        assert folder in sys.path
    finally:
        while folder in sys.path:
            sys.path.remove(folder)
