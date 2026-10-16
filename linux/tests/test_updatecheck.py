import subprocess
import tempfile
from pathlib import Path
from unittest import mock

from workshortcuts import updatecheck

try:
    from workshortcuts import keeperqt
except ImportError:  # PySide6 is optional
    keeperqt = None

_IDENTITY = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]


def _git(folder, *args):
    subprocess.run(["git", *_IDENTITY, "-C", str(folder), *args], check=True, capture_output=True, text=True)


def _commit(folder, name, text="x", message=None):
    (Path(folder) / name).write_text(text, encoding="utf-8")
    _git(folder, "add", name)
    _git(folder, "commit", "-m", message or f"add {name}")


def _repos():
    """A bare origin, the checkout under test, and a second clone that pushes new work."""
    root = Path(tempfile.mkdtemp())
    origin, mine, other = root / "origin.git", root / "mine", root / "other"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(origin)], check=True, capture_output=True)
    subprocess.run(["git", "clone", str(origin), str(mine)], check=True, capture_output=True)
    _commit(mine, "first.txt")
    _git(mine, "push", "-u", "origin", "main")
    subprocess.run(["git", "clone", str(origin), str(other)], check=True, capture_output=True)
    return origin, mine, other


def test_a_folder_that_is_not_a_checkout_has_nothing_to_check():
    with mock.patch.object(updatecheck, "REPO_ROOT", Path(tempfile.mkdtemp())):
        assert updatecheck.available() is False


def test_new_upstream_commits_are_counted_and_described_without_changing_any_file():
    _origin, mine, other = _repos()
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        assert updatecheck.available() is True
        assert updatecheck.check().behind == 0
        _commit(other, "second.txt", message="Fix the thing")
        _commit(other, "third.txt", message="Add the other thing")
        _git(other, "push")
        status = updatecheck.check()
        assert (status.behind, status.ahead) == (2, 0)
        assert status.subjects == ("Add the other thing", "Fix the thing")
        assert status.head == subprocess.run(
            ["git", "-C", str(other), "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout.strip()
    assert not (mine / "second.txt").exists()


def test_updating_fast_forwards_and_lists_what_changed():
    _origin, mine, other = _repos()
    _commit(other, "lib.ahk", message="Change a hotkey")
    _commit(other, "notes.txt")
    _git(other, "push")
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        updatecheck.check()
        files = updatecheck.apply()
        assert sorted(files) == ["lib.ahk", "notes.txt"]
        assert updatecheck.autohotkey_changed(files) and not updatecheck.autohotkey_changed(["notes.txt"])
        assert updatecheck.check().behind == 0
        assert updatecheck.apply() == []  # nothing left to install
    assert (mine / "lib.ahk").exists()


def test_local_edits_to_tracked_files_stop_the_update_but_new_files_do_not():
    _origin, mine, other = _repos()
    _commit(other, "second.txt")
    _git(other, "push")
    (mine / "untracked.txt").write_text("mine", encoding="utf-8")
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        updatecheck.check()
        (mine / "first.txt").write_text("edited", encoding="utf-8")
        try:
            updatecheck.apply()
        except updatecheck.UpdateError as exc:
            assert "first.txt" in str(exc) and "Local changes" in str(exc)
        else:
            raise AssertionError("expected the edit to block the update")
        assert not (mine / "second.txt").exists()
        _git(mine, "checkout", "first.txt")
        assert updatecheck.apply() == ["second.txt"]


def test_a_checkout_with_its_own_commits_is_flagged_and_not_merged():
    _origin, mine, other = _repos()
    _commit(mine, "local.txt")
    _commit(other, "remote.txt")
    _git(other, "push")
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        status = updatecheck.check()
        assert (status.behind, status.ahead) == (1, 1)
        try:
            updatecheck.apply()
        except updatecheck.UpdateError as exc:
            assert str(exc).startswith("Could not update")
        else:
            raise AssertionError("expected a fast-forward refusal")


def test_an_unreachable_remote_is_an_error_message_not_a_crash():
    origin, mine, _other = _repos()
    origin.rename(origin.with_name("gone.git"))
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        try:
            updatecheck.check()
        except updatecheck.UpdateError as exc:
            assert str(exc)
        else:
            raise AssertionError("expected an error")


def test_the_windows_quit_helper_stops_the_daemon_autohotkey_and_the_editor():
    command = updatecheck.windows_quit_command(99, r"C:\work_ahk\main.ahk")
    assert command[1] == "-c"
    assert command[3:] == ["99", r"C:\work_ahk\main.ahk"]
    script = command[2]
    assert "'taskkill', '/PID', pid, '/T', '/F'" in script
    assert "gui\\\\launch.py" in script
    assert "Stop-Process" in script
    assert "os.getpid()" in script  # the helper's own command line mentions the script, so it must spare itself


def test_the_windows_restart_helper_restarts_autohotkey_and_falls_back_to_the_daemon():
    command = updatecheck.windows_restart_command(
        4321, r"C:\work_ahk\linux", r"C:\AHK\AutoHotkey64.exe", r"C:\work_ahk\main.ahk"
    )
    assert command[1] == "-c"
    assert command[3:] == ["4321", command[0], r"C:\work_ahk\linux", r"C:\AHK\AutoHotkey64.exe", r"C:\work_ahk\main.ahk"]
    script = command[2]
    assert "'taskkill', '/PID', pid, '/T', '/F'" in script  # the window and worker; the helper is detached
    assert "[ahk, '/restart', script]" in script
    assert "workshortcuts.keeper_win" in script  # when AutoHotkey itself cannot be found


class _Prefs(dict):
    def value(self, key, default=None):
        return self.get(key, default)

    def setValue(self, key, value):
        self[key] = value


def _app(**prefs):
    app = mock.Mock()
    app._prefs = _Prefs(prefs)
    app._update_busy = True
    app._update_now = mock.Mock()
    return app


_STATUS = updatecheck.UpdateStatus(2, 0, "abc123", ("Fix the thing", "Older"))


def test_an_update_is_announced_once_per_upstream_commit_unless_asked_for():
    if keeperqt is None:
        return
    app = _app()
    keeperqt.KeeperApp._update_checked(app, _STATUS, False)
    assert app._show_notice.call_count == 1 and "2 new changes: Fix the thing" in app._show_notice.call_args.args[1]
    app._update_now.setVisible.assert_called_with(True)
    keeperqt.KeeperApp._update_checked(app, _STATUS, False)  # six hours later, same commit
    assert app._show_notice.call_count == 1
    keeperqt.KeeperApp._update_checked(app, _STATUS, True)  # the user asked
    assert app._show_notice.call_count == 2
    newer = updatecheck.UpdateStatus(3, 0, "def456", ("Newest",))
    keeperqt.KeeperApp._update_checked(app, newer, False)
    assert app._show_notice.call_count == 3


def test_failed_and_up_to_date_checks_are_silent_unless_the_user_asked():
    if keeperqt is None:
        return
    app = _app()
    keeperqt.KeeperApp._update_checked(app, "Could not resolve host", False)
    keeperqt.KeeperApp._update_checked(app, updatecheck.UpdateStatus(0, 0, "abc", ()), False)
    app._show_notice.assert_not_called()
    keeperqt.KeeperApp._update_checked(app, "Could not resolve host", True)
    assert "Could not resolve host" in app._show_notice.call_args.args[1]
    keeperqt.KeeperApp._update_checked(app, updatecheck.UpdateStatus(0, 0, "abc", ()), True)
    assert "latest version" in app._show_notice.call_args.args[1]
    app._update_now.setVisible.assert_called_with(False)


def test_turning_the_check_off_stops_the_timer_and_is_remembered():
    if keeperqt is None:
        return
    app = _app()
    app._updates_enabled = lambda: keeperqt.KeeperApp._updates_enabled(app)
    app._apply_update_schedule = lambda: keeperqt.KeeperApp._apply_update_schedule(app)
    assert keeperqt.KeeperApp._updates_enabled(app) is True  # on by default
    keeperqt.KeeperApp._set_updates_enabled(app, False)
    assert app._prefs["updates/enabled"] is False and keeperqt.KeeperApp._updates_enabled(app) is False
    app._update_timer.stop.assert_called_once()
    app._update_timer.isActive.return_value = False
    keeperqt.KeeperApp._scheduled_update_check(app)  # a check already queued does nothing while it is off
    app.check_for_updates.assert_not_called()
    assert keeperqt.KeeperApp._updates_enabled(_app(**{"updates/enabled": "false"})) is False  # as an INI file stores it


def test_after_an_update_each_os_restarts_in_its_own_way():
    if keeperqt is None:
        return
    with mock.patch.object(keeperqt.QTimer, "singleShot") as later:
        app = _app()
        with mock.patch.object(keeperqt.sys, "platform", "win32"):
            keeperqt.KeeperApp._update_done(app, ["lib/keeper_fill.ahk", "linux/x.py"])
        assert "Work Shortcuts" in app._show_notice.call_args.args[1]
        later.assert_called_with(2000, app._restart_windows)

        app = _app()
        with mock.patch.object(keeperqt.sys, "platform", "win32"):
            keeperqt.KeeperApp._update_done(app, ["linux/x.py"])
        assert "Work Shortcuts" in app._show_notice.call_args.args[1]

        app = _app()
        with mock.patch.object(keeperqt.sys, "platform", "linux"), mock.patch.object(keeperqt, "_service_is_installed", return_value=True):
            keeperqt.KeeperApp._update_done(app, ["linux/x.py"])
        later.assert_called_with(2000, app.restart_service)

        later.reset_mock()
        app = _app()
        with mock.patch.object(keeperqt.sys, "platform", "linux"), mock.patch.object(keeperqt, "_service_is_installed", return_value=False):
            keeperqt.KeeperApp._update_done(app, ["linux/x.py"])
        later.assert_not_called()
        assert "Restart Keeper Fill" in app._show_notice.call_args.args[1]

        later.reset_mock()
        keeperqt.KeeperApp._update_done(app, "Local changes are in the way (a.py).")
        assert app._show_notice.call_args.args[1].startswith("Local changes")
        assert later.call_args.args[0] == 0  # the reason stays on screen; nothing restarts


def test_quit_on_windows_launches_the_helper_detached():
    if keeperqt is None:
        return
    app = mock.Mock()
    with mock.patch.object(keeperqt.subprocess, "Popen") as popen, mock.patch.object(keeperqt.os, "getppid", return_value=777):
        keeperqt.KeeperApp._quit_windows(app)
    command = popen.call_args.args[0]
    assert command[3] == "777" and command[0] == keeperqt.sys.executable
    assert popen.call_args.kwargs["creationflags"] & 0x08000008


def test_the_windows_restart_launches_the_helper_detached():
    if keeperqt is None:
        return
    app = mock.Mock()
    with mock.patch.object(keeperqt.subprocess, "Popen") as popen, mock.patch.object(keeperqt.os, "getppid", return_value=777):
        keeperqt.KeeperApp._restart_windows(app)
    command = popen.call_args.args[0]
    assert command[3] == "777" and command[0] == keeperqt.sys.executable
