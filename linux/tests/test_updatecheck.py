import io
import json
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path
from unittest import mock

import pytest

from workshortcuts import paths as app_paths
from workshortcuts import updatecheck


@pytest.fixture(autouse=True)
def _pin_allows_the_temporary_origin(monkeypatch):
    monkeypatch.setattr(updatecheck, "PINNED_ORIGINS", ("*",))

try:
    from workshortcuts import keeperqt
except ImportError:  # PySide6 is optional
    keeperqt = None

_IDENTITY = [
    "-c", "user.name=Test",
    "-c", "user.email=test@example.com",
    "-c", "commit.gpgsign=false",
]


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


def _omarchy_checkout(root: Path, sha: str = "a" * 40) -> None:
    git = root / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git / "refs" / "heads" / "main").write_text(sha + "\n", encoding="utf-8")
    (git / "config").write_text(
        '[remote "origin"]\n'
        "\turl = https://github.com/monobrau/work_ahk.git\n"
        '[branch "main"]\n'
        "\tremote = origin\n"
        "\tmerge = refs/heads/main\n",
        encoding="utf-8",
    )


def _omarchy(root: Path, gh):
    return mock.patch.multiple(
        updatecheck,
        REPO_ROOT=root,
        _on_omarchy=mock.Mock(return_value=True),
        _gh_executable=mock.Mock(return_value="gh"),
        _gh=gh,
    )


def test_omarchy_without_git_checks_and_fast_forwards_through_gh():
    root = Path(tempfile.mkdtemp())
    local = "a" * 40
    _omarchy_checkout(root, local)
    (root / "notes.txt").write_bytes(b"old\n")
    blob = updatecheck._blob_sha(root / "notes.txt")
    upstream = "b" * 40
    calls: list[tuple] = []

    def gh(*args, timeout=30, binary=False):
        calls.append(args)
        path = args[-1] if args[0] == "api" else ""
        if args[:2] == ("repo", "sync"):
            assert args[3] == "main"  # --branch main
            (root / "notes.txt").write_bytes(b"new\n")
            (root / ".git" / "refs" / "heads" / "main").write_text(upstream + "\n", encoding="utf-8")
            return ""
        if "/commits/" in path:
            return json.dumps({"sha": upstream})
        if "/compare/" in path:
            return json.dumps({
                "ahead_by": 1,
                "behind_by": 0,
                "commits": [{"commit": {"message": "Fix the thing\n\nmore"}}],
                "files": [{"filename": "notes.txt"}],
            })
        if "/git/trees/" in path:
            return json.dumps({"truncated": False, "tree": [{"path": "notes.txt", "type": "blob", "sha": blob}]})
        raise AssertionError(args)

    import json
    with mock.patch("workshortcuts.updatecheck.shutil.which", return_value=None), _omarchy(root, gh):
        assert updatecheck.available() is True
        status = updatecheck.check()
        assert (status.behind, status.ahead, status.head, status.subjects) == (1, 0, upstream, ("Fix the thing",))
        assert updatecheck.apply() == ["notes.txt"]
    assert (root / "notes.txt").read_bytes() == b"new\n"
    assert any(call[:2] == ("repo", "sync") for call in calls)
    assert not any("tarball" in call[-1] for call in calls if call[0] == "api")


def test_omarchy_uses_the_archive_when_gh_cannot_find_git_and_keeps_local_edits():
    import io
    import tarfile

    root = Path(tempfile.mkdtemp())
    local = "c" * 40
    _omarchy_checkout(root, local)
    (root / "notes.txt").write_bytes(b"old\n")
    (root / "gone.txt").write_bytes(b"gone\n")
    (root / "mine.txt").write_bytes(b"untracked\n")
    notes_sha = updatecheck._blob_sha(root / "notes.txt")
    gone_sha = updatecheck._blob_sha(root / "gone.txt")
    upstream = "d" * 40
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, body in (("notes.txt", b"new\n"), ("added.txt", b"add\n")):
            data = io.BytesIO(body)
            info = tarfile.TarInfo(f"monobrau-work_ahk-{upstream}/{name}")
            info.size = len(body)
            tar.addfile(info, data)
    archive = buf.getvalue()

    def gh(*args, timeout=30, binary=False):
        path = args[-1] if args[0] == "api" else ""
        if args[:2] == ("repo", "sync"):
            raise updatecheck.UpdateError("git: executable file not found in $PATH")
        if "/commits/" in path:
            return json.dumps({"sha": upstream})
        if "/compare/" in path:
            return json.dumps({
                "ahead_by": 2,
                "behind_by": 0,
                "commits": [{"commit": {"message": "Add the other thing"}}, {"commit": {"message": "Fix the thing"}}],
                "files": [{"filename": "notes.txt"}, {"filename": "added.txt"}, {"filename": "gone.txt"}],
            })
        if "/git/trees/" in path:
            return json.dumps({"truncated": False, "tree": [
                {"path": "notes.txt", "type": "blob", "sha": notes_sha},
                {"path": "gone.txt", "type": "blob", "sha": gone_sha},
            ]})
        if "/tarball/" in path and binary:
            return archive
        raise AssertionError(args)

    with mock.patch("workshortcuts.updatecheck.shutil.which", return_value=None), _omarchy(root, gh):
        assert updatecheck.apply() == ["notes.txt", "added.txt", "gone.txt"]
    assert (root / "notes.txt").read_bytes() == b"new\n"
    assert (root / "added.txt").read_bytes() == b"add\n"
    assert not (root / "gone.txt").exists()
    assert (root / "mine.txt").read_bytes() == b"untracked\n"
    assert (root / ".git" / "refs" / "heads" / "main").read_text(encoding="utf-8").strip() == upstream

    (root / "notes.txt").write_bytes(b"edited\n")
    (root / ".git" / "refs" / "heads" / "main").write_text(local + "\n", encoding="utf-8")
    with mock.patch("workshortcuts.updatecheck.shutil.which", return_value=None), _omarchy(root, gh):
        try:
            updatecheck.apply()
        except updatecheck.UpdateError as exc:
            assert "notes.txt" in str(exc) and "Local changes" in str(exc)
        else:
            raise AssertionError("expected the edit to block the update")
    assert (root / "notes.txt").read_bytes() == b"edited\n"


def test_omarchy_does_not_sync_when_the_checkout_has_its_own_commits():
    root = Path(tempfile.mkdtemp())
    _omarchy_checkout(root, "e" * 40)

    def gh(*args, timeout=30, binary=False):
        path = args[-1]
        if "/commits/" in path:
            return '{"sha": "' + ("f" * 40) + '"}'
        if "/compare/" in path:
            return '{"ahead_by": 1, "behind_by": 1, "commits": [], "files": []}'
        raise AssertionError(args)

    with mock.patch("workshortcuts.updatecheck.shutil.which", return_value=None), _omarchy(root, gh):
        status = updatecheck.check()
        assert (status.behind, status.ahead) == (1, 1)
        try:
            updatecheck.apply()
        except updatecheck.UpdateError as exc:
            assert str(exc).startswith("Could not update")
        else:
            raise AssertionError("expected a fast-forward refusal")


def test_without_git_a_non_omarchy_machine_has_nothing_to_check():
    root = Path(tempfile.mkdtemp())
    _omarchy_checkout(root)
    with mock.patch("workshortcuts.updatecheck.shutil.which", return_value=None), mock.patch.object(updatecheck, "REPO_ROOT", root), mock.patch.object(updatecheck, "_on_omarchy", return_value=False):
        assert updatecheck.available() is False


def test_the_omarchy_mise_shim_counts_as_gh():
    root = Path(tempfile.mkdtemp())
    shim = root / ".local" / "share" / "mise" / "shims" / "gh"
    shim.parent.mkdir(parents=True)
    shim.write_text("", encoding="utf-8")
    with mock.patch("workshortcuts.updatecheck.shutil.which", return_value=None), mock.patch.object(updatecheck, "_on_omarchy", return_value=True), mock.patch.object(updatecheck.Path, "home", return_value=root):
        assert updatecheck._gh_executable() == str(shim)


def test_the_windows_quit_helper_stops_the_daemon_autohotkey_and_the_editor():
    command = updatecheck.windows_quit_command(99, r"C:\work_ahk\main.ahk")
    assert command[1] == "-c"
    assert command[3:] == ["99", r"C:\work_ahk\main.ahk"]
    script = command[2]
    assert "'taskkill', '/PID', pid, '/F'" in script
    assert "/T" not in script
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
    assert "'taskkill', '/PID', pid, '/F'" in script
    assert "/T" not in script
    assert "[ahk, '/restart', script]" in script
    assert "workshortcuts.keeper_win" in script  # when AutoHotkey itself cannot be found
    assert "0x09000008" in script  # breakaway from job so the helper survives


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
        later.assert_called_with(2000, app._restart_after_update)

        app = _app()
        with mock.patch.object(keeperqt.sys, "platform", "win32"):
            keeperqt.KeeperApp._update_done(app, ["linux/x.py"])
        assert "Work Shortcuts" in app._show_notice.call_args.args[1]

        app = _app()
        with mock.patch.object(keeperqt.sys, "platform", "linux"), mock.patch.object(keeperqt, "_service_is_installed", return_value=True):
            keeperqt.KeeperApp._update_done(app, ["linux/x.py"])
        later.assert_called_with(2000, app._restart_after_update)

        later.reset_mock()
        app = _app()
        with mock.patch.object(keeperqt.sys, "platform", "linux"), mock.patch.object(keeperqt, "_service_is_installed", return_value=False), mock.patch.object(keeperqt, "_keeper_service_installed", return_value=False):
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
    flags = popen.call_args.kwargs["creationflags"]
    assert flags & 0x08000008  # DETACHED_PROCESS | CREATE_NO_WINDOW
    assert flags & 0x01000000  # CREATE_BREAKAWAY_FROM_JOB


def test_the_windows_restart_launches_the_helper_detached():
    if keeperqt is None:
        return
    app = mock.Mock()
    with mock.patch.object(keeperqt.subprocess, "Popen") as popen, mock.patch.object(keeperqt.os, "getppid", return_value=777):
        keeperqt.KeeperApp._restart_windows(app)
    command = popen.call_args.args[0]
    assert command[3] == "777" and command[0] == keeperqt.sys.executable


def test_an_unexpected_origin_and_a_git_hook_block_the_update():
    _origin, mine, other = _repos()
    _commit(other, "second.txt")
    _git(other, "push")
    with mock.patch.object(updatecheck, "REPO_ROOT", mine), mock.patch.object(
        updatecheck, "PINNED_ORIGINS", ("https://github.com/monobrau/work_ahk",)
    ):
        try:
            updatecheck.apply()
        except updatecheck.UpdateError as exc:
            assert "origin" in str(exc)
        else:
            raise AssertionError("expected the origin check")
    assert not (mine / "second.txt").exists()

    hook = mine / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        try:
            updatecheck.apply()
        except updatecheck.UpdateError as exc:
            assert "pre-commit" in str(exc)
        else:
            raise AssertionError("expected the hook check")
    assert not (mine / "second.txt").exists()


def test_rollback_returns_the_checkout_to_the_recorded_commit():
    _origin, mine, other = _repos()
    _commit(other, "second.txt")
    _git(other, "push")
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        assert updatecheck.apply() == ["second.txt"]
        updatecheck.rollback()
    assert not (mine / "second.txt").exists()


def test_extract_release_unwraps_one_top_directory_and_keeps_modes():
    dest = Path(tempfile.mkdtemp()) / "out"
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w:gz") as tar:
        script = b"#!/bin/sh\n"
        info = tarfile.TarInfo("monobrau-work_ahk-abc/run.sh")
        info.size = len(script)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(script))
        readme = tarfile.TarInfo("monobrau-work_ahk-abc/README.md")
        body = b"hi\n"
        readme.size = len(body)
        tar.addfile(readme, io.BytesIO(body))
    updatecheck.extract_release(blob.getvalue(), dest)
    assert (dest / "run.sh").read_bytes() == script
    assert (dest / "run.sh").stat().st_mode & 0o111
    assert (dest / "README.md").read_bytes() == body
    assert not (dest / "monobrau-work_ahk-abc").exists()


def test_extract_release_keeps_a_git_archive_layout():
    dest = Path(tempfile.mkdtemp()) / "out"
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w:gz") as tar:
        readme = tarfile.TarInfo("README.md")
        body = b"hi\n"
        readme.size = len(body)
        tar.addfile(readme, io.BytesIO(body))
        marker = tarfile.TarInfo("linux/workshortcuts/marker.py")
        code = b"marker\n"
        marker.size = len(code)
        tar.addfile(marker, io.BytesIO(code))
    updatecheck.extract_release(blob.getvalue(), dest)
    assert (dest / "README.md").read_bytes() == body
    assert (dest / "linux" / "workshortcuts" / "marker.py").read_bytes() == code


def test_an_installed_copy_refuses_another_origin(monkeypatch):
    monkeypatch.setattr(
        updatecheck,
        "PINNED_ORIGINS",
        ("https://github.com/monobrau/work_ahk",),
    )
    installed = Path(tempfile.mkdtemp()) / "workshortcuts"
    installed.mkdir()
    record = Path(tempfile.mkdtemp()) / "install.json"
    record.write_text(
        json.dumps({"sha": "abc", "branch": "main", "origin": "/tmp/not-work-shortcuts.git"}),
        encoding="utf-8",
    )
    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
    ):
        with pytest.raises(updatecheck.UpdateError, match="origin"):
            updatecheck.check()


def test_an_installed_copy_updates_from_a_tarball_and_can_undo_it():
    origin, mine, other = _repos()
    installed = Path(tempfile.mkdtemp()) / "workshortcuts"
    installed.mkdir()
    (installed / "old.txt").write_text("old", encoding="utf-8")
    record = Path(tempfile.mkdtemp()) / "install.json"
    sha = subprocess.run(
        ["git", "-C", str(mine), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    record.write_text(
        json.dumps({"sha": sha, "branch": "main", "origin": str(origin)}),
        encoding="utf-8",
    )
    package = other / "linux" / "workshortcuts"
    package.mkdir(parents=True)
    (package / "marker.py").write_text("marker\n", encoding="utf-8")
    tool = other / "run.sh"
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    tool.chmod(0o755)
    _git(other, "add", "linux", "run.sh")
    _git(other, "commit", "-m", "Ship the fix")
    _git(other, "push")
    cache = Path(tempfile.mkdtemp())
    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    ):
        assert updatecheck.available() is True
        status = updatecheck.check()
        assert status.behind == 1 and status.subjects == ("Ship the fix",)
        changed = updatecheck.apply()
        assert "run.sh" in changed and "old.txt" in changed
        assert (installed / "run.sh").read_text(encoding="utf-8") == "#!/bin/sh\n"
        assert (installed / "run.sh").stat().st_mode & 0o111
        assert (installed / "linux" / "workshortcuts" / "marker.py").is_file()
        assert not (installed / ".git").exists()
        assert not (installed / "old.txt").exists()
        saved = json.loads(record.read_text(encoding="utf-8"))
        assert saved["sha"] != sha and saved["previous"] == sha
        updatecheck.rollback()
    assert (installed / "old.txt").read_text(encoding="utf-8") == "old"
    assert not (installed / "run.sh").exists()
    assert json.loads(record.read_text(encoding="utf-8"))["sha"] == sha


def test_a_windows_install_swaps_after_the_running_apps_exit():
    origin, mine, other = _repos()
    installed = Path(tempfile.mkdtemp()) / "app"
    installed.mkdir()
    (installed / "old.txt").write_text("old", encoding="utf-8")
    record = Path(tempfile.mkdtemp()) / "install.json"
    sha = subprocess.run(
        ["git", "-C", str(mine), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    record.write_text(
        json.dumps({"sha": sha, "branch": "main", "origin": str(origin)}),
        encoding="utf-8",
    )
    package = other / "linux" / "workshortcuts"
    package.mkdir(parents=True)
    (package / "marker.py").write_text("marker\n", encoding="utf-8")
    _git(other, "add", "linux")
    _git(other, "commit", "-m", "Ship the fix")
    _git(other, "push")
    cache = Path(tempfile.mkdtemp())
    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(updatecheck, "_defer_swap", lambda: True),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    ):
        changed = updatecheck.apply()
        assert any(name.endswith("marker.py") for name in changed)
        assert (installed / "old.txt").is_file()
        assert not (installed / "linux").exists()
        assert updatecheck.pending_release()
        assert json.loads(record.read_text(encoding="utf-8"))["sha"] == sha
        updatecheck.rollback()
        assert not updatecheck.pending_release()
        assert not installed.with_name("app.next").exists()
        updatecheck.apply()
        updatecheck._complete_pending_swap()
        assert not updatecheck.pending_release()
        saved = json.loads(record.read_text(encoding="utf-8"))
        assert saved["sha"] != sha and saved["previous"] == sha
    assert (installed / "linux" / "workshortcuts" / "marker.py").is_file()
    assert not (installed / "old.txt").exists()


def test_the_installed_copy_is_recognized_when_its_path_is_not_canonical(tmp_path, monkeypatch):
    install = tmp_path / "WorkShortcuts" / "app"
    install.mkdir(parents=True)
    record = tmp_path / "WorkShortcuts" / "install.json"
    record.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(app_paths, "REPO_ROOT", install)
    monkeypatch.setattr(app_paths, "install_root", lambda: install / "linux" / "..")
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    assert app_paths.running_as_install() is True
    (install / ".git").mkdir()
    assert app_paths.running_as_install() is False


def test_a_folder_with_no_checkout_and_no_config_uses_the_saved_settings(tmp_path, monkeypatch):
    user = tmp_path / "config"
    user.mkdir()
    (user / "config.ini").write_text("[User]\n", encoding="utf-8")
    install = tmp_path / "app"
    install.mkdir()
    monkeypatch.setattr(app_paths, "USER_DATA_DIR", user)
    monkeypatch.setattr(app_paths, "REPO_ROOT", install)
    monkeypatch.setattr(app_paths, "running_as_install", lambda: False)
    assert app_paths.config_path() == user / "config.ini"

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / ".git").mkdir()
    monkeypatch.setattr(app_paths, "REPO_ROOT", checkout)
    assert app_paths.config_path() == checkout / "config.ini"


def test_installed_mirror_survives_rewritten_remote_history():
    """A force-pushed upstream must not wedge the private bare cache on non-fast-forward."""
    origin, mine, other = _repos()
    installed = Path(tempfile.mkdtemp()) / "workshortcuts"
    installed.mkdir()
    (installed / "linux" / "workshortcuts").mkdir(parents=True)
    (installed / "linux" / "workshortcuts" / "marker.py").write_text("old\n", encoding="utf-8")
    record = Path(tempfile.mkdtemp()) / "install.json"
    sha = subprocess.run(
        ["git", "-C", str(mine), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    record.write_text(
        json.dumps({"sha": sha, "branch": "main", "origin": str(origin)}),
        encoding="utf-8",
    )
    cache = Path(tempfile.mkdtemp())
    patches = (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    )
    with patches[0], patches[1], patches[2], patches[3]:
        assert updatecheck.check().behind == 0
        assert (cache / "source.git").exists()

    # Advance the cache to a tip we will later rewrite away (non-local path only).
    _commit(other, "side.txt", message="Side tip that will be rewritten away")
    _git(other, "push")
    with patches[0], patches[1], patches[2], patches[3]:
        status = updatecheck.check()
        assert status.behind == 0  # remote-only path: no update offer
        # Leave the install on the old sha; last_checked_sha notes the tip.
        saved = json.loads(record.read_text(encoding="utf-8"))
        assert saved["sha"] == sha
        assert saved.get("last_checked_sha")

    # Reset off that tip and force-push a divergent commit so a plain
    # `fetch branch:refs/heads/branch` against the cached mirror rejects.
    _git(other, "reset", "--hard", "HEAD~1")
    package = other / "linux" / "workshortcuts"
    package.mkdir(parents=True, exist_ok=True)
    (package / "marker.py").write_text("new\n", encoding="utf-8")
    _git(other, "add", "linux")
    _git(other, "commit", "-m", "Ship after rewrite")
    _git(other, "push", "--force", "origin", "main")
    after_tip = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    assert after_tip != sha
    plain = subprocess.run(
        ["git", "-C", str(cache / "source.git"), "fetch", "origin", "main:refs/heads/main"],
        capture_output=True,
        text=True,
    )
    assert plain.returncode != 0
    assert "non-fast-forward" in (plain.stderr + plain.stdout)

    with patches[0], patches[1], patches[2], patches[3]:
        status = updatecheck.check()
        assert status.behind >= 1
        assert status.head == after_tip
        changed = updatecheck.apply()
        assert any(name.endswith("marker.py") for name in changed)
    assert (installed / "linux" / "workshortcuts" / "marker.py").read_text(encoding="utf-8") == "new\n"
    assert json.loads(record.read_text(encoding="utf-8"))["sha"] == after_tip


def test_installed_copy_ignores_dirty_files_in_a_separate_git_checkout():
    origin, mine, other = _repos()
    installed = Path(tempfile.mkdtemp()) / "workshortcuts"
    installed.mkdir()
    (installed / "linux" / "workshortcuts").mkdir(parents=True)
    (installed / "linux" / "workshortcuts" / "ok.py").write_text("ok\n", encoding="utf-8")
    record = Path(tempfile.mkdtemp()) / "install.json"
    sha = subprocess.run(
        ["git", "-C", str(mine), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    record.write_text(
        json.dumps({"sha": sha, "branch": "main", "origin": str(origin)}),
        encoding="utf-8",
    )
    (mine / "ScToolLauncher").mkdir(exist_ok=True)
    (mine / "ScToolLauncher" / "README.md").write_text("local edit\n", encoding="utf-8")
    (mine / "ScToolLauncher" / "ScToolLauncher.ahk").write_text("; dirty\n", encoding="utf-8")
    package = other / "linux" / "workshortcuts"
    package.mkdir(parents=True)
    (package / "ok.py").write_text("newer\n", encoding="utf-8")
    _git(other, "add", "linux")
    _git(other, "commit", "-m", "Update installed tree")
    _git(other, "push")
    cache = Path(tempfile.mkdtemp())
    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    ):
        changed = updatecheck.apply()
        assert any(name.endswith("ok.py") for name in changed)
    assert (installed / "linux" / "workshortcuts" / "ok.py").read_text(encoding="utf-8") == "newer\n"
    assert (mine / "ScToolLauncher" / "README.md").read_text(encoding="utf-8") == "local edit\n"


def test_checkout_update_error_points_at_the_installer_when_an_install_exists(tmp_path, monkeypatch):
    origin, mine, other = _repos()
    _commit(other, "second.txt")
    _git(other, "push")
    (mine / "first.txt").write_text("edited", encoding="utf-8")
    install_root = tmp_path / "app"
    install_root.mkdir()
    record = tmp_path / "install.json"
    record.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(app_paths, "install_root", lambda: install_root)
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    with mock.patch.object(updatecheck, "REPO_ROOT", mine):
        updatecheck.check()
        with pytest.raises(updatecheck.UpdateError, match=r"install-windows|install-fedora|installed copy"):
            updatecheck.apply()


def test_preferred_branch_is_main_when_recording_an_install():
    assert updatecheck.preferred_tracking_branch("main") == "main"
    assert updatecheck.preferred_tracking_branch("claude/add-to-repo-01HjYoWhkF66cZks28kfxP3g") == "main"
    assert updatecheck.preferred_tracking_branch("feature/experiment") == "main"


def test_installed_copy_migrates_from_a_divergent_recorded_branch():
    origin, mine, other = _repos()
    _git(other, "checkout", "-b", "side")
    (other / "side.txt").write_text("side\n", encoding="utf-8")
    _git(other, "add", "side.txt")
    _git(other, "commit", "-m", "Side branch work")
    _git(other, "push", "-u", "origin", "side")
    side_sha = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    _git(other, "checkout", "main")
    package = other / "linux" / "workshortcuts"
    package.mkdir(parents=True)
    (package / "marker.py").write_text("from-main\n", encoding="utf-8")
    _git(other, "add", "linux")
    _git(other, "commit", "-m", "Landed on main")
    _git(other, "push", "origin", "main")
    tip = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    installed = Path(tempfile.mkdtemp()) / "workshortcuts"
    installed.mkdir()
    (installed / "linux" / "workshortcuts").mkdir(parents=True)
    (installed / "linux" / "workshortcuts" / "marker.py").write_text("from-side\n", encoding="utf-8")
    record = Path(tempfile.mkdtemp()) / "install.json"
    record.write_text(
        json.dumps({"sha": side_sha, "branch": "side", "origin": str(origin)}),
        encoding="utf-8",
    )
    cache = Path(tempfile.mkdtemp())
    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    ):
        status = updatecheck.check()
        assert status.behind >= 1
        assert status.ahead == 0
        assert status.head == tip
        updatecheck.apply()
    saved = json.loads(record.read_text(encoding="utf-8"))
    assert saved["branch"] == "main"
    assert saved["sha"] == tip
    assert (installed / "linux" / "workshortcuts" / "marker.py").read_text(encoding="utf-8") == "from-main\n"


def test_installed_copy_updates_after_the_recorded_commit_is_rewritten_away():
    origin, mine, other = _repos()
    package = other / "linux" / "workshortcuts"
    package.mkdir(parents=True)
    (package / "marker.py").write_text("before\n", encoding="utf-8")
    _git(other, "add", "linux")
    _git(other, "commit", "-m", "Install this tip")
    _git(other, "push")
    installed_sha = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    installed = Path(tempfile.mkdtemp()) / "workshortcuts"
    installed.mkdir()
    (installed / "linux" / "workshortcuts").mkdir(parents=True)
    (installed / "linux" / "workshortcuts" / "marker.py").write_text("before\n", encoding="utf-8")
    record = Path(tempfile.mkdtemp()) / "install.json"
    record.write_text(
        json.dumps({"sha": installed_sha, "branch": "main", "origin": str(origin)}),
        encoding="utf-8",
    )
    cache = Path(tempfile.mkdtemp())
    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    ):
        assert updatecheck.check().behind == 0

    _git(other, "reset", "--hard", "HEAD~1")
    package.mkdir(parents=True, exist_ok=True)
    (package / "marker.py").write_text("after-rewrite\n", encoding="utf-8")
    _git(other, "add", "linux")
    _git(other, "commit", "-m", "Replacement tip")
    _git(other, "push", "--force", "origin", "main")
    tip = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    assert tip != installed_sha

    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    ):
        status = updatecheck.check()
        assert status.behind >= 1
        assert status.head == tip
        updatecheck.apply()
    assert (installed / "linux" / "workshortcuts" / "marker.py").read_text(encoding="utf-8") == "after-rewrite\n"
    assert json.loads(record.read_text(encoding="utf-8"))["sha"] == tip


def test_installed_copy_follows_main_when_record_still_names_an_old_default_branch():
    origin, mine, other = _repos()
    installed = Path(tempfile.mkdtemp()) / "workshortcuts"
    installed.mkdir()
    (installed / "linux" / "workshortcuts").mkdir(parents=True)
    (installed / "linux" / "workshortcuts" / "marker.py").write_text("old\n", encoding="utf-8")
    record = Path(tempfile.mkdtemp()) / "install.json"
    sha = subprocess.run(
        ["git", "-C", str(mine), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    # Simulate an install that recorded GitHub's stale default agent branch name.
    record.write_text(
        json.dumps({
            "sha": sha,
            "branch": "claude/add-to-repo-01HjYoWhkF66cZks28kfxP3g",
            "origin": str(origin),
        }),
        encoding="utf-8",
    )
    package = other / "linux" / "workshortcuts"
    package.mkdir(parents=True)
    (package / "marker.py").write_text("from-main\n", encoding="utf-8")
    _git(other, "add", "linux")
    _git(other, "commit", "-m", "Landed on main")
    _git(other, "push")
    tip = subprocess.run(
        ["git", "-C", str(other), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    cache = Path(tempfile.mkdtemp())
    with (
        mock.patch.object(updatecheck, "REPO_ROOT", installed),
        mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(app_paths, "cache_dir", lambda: cache),
    ):
        status = updatecheck.check()
        assert status.behind == 1 and status.head == tip
        updatecheck.apply()
    saved = json.loads(record.read_text(encoding="utf-8"))
    assert saved["branch"] == "main"
    assert saved["sha"] == tip
    assert (installed / "linux" / "workshortcuts" / "marker.py").read_text(encoding="utf-8") == "from-main\n"


def test_windows_finish_command_bootstraps_sys_path_and_logs_import_failures(tmp_path, monkeypatch):
    record = tmp_path / "install.json"
    record.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    linux_root = str(tmp_path / "app" / "linux")
    command = updatecheck.windows_finish_command(
        42,
        linux_root,
        r"C:\AHK\AutoHotkey64.exe",
        str(tmp_path / "app" / "keeper.ahk"),
        str(tmp_path / "app" / "main.ahk"),
    )
    assert command[0] == updatecheck.sys.executable
    assert command[1] == "-c"
    assert command[3:] == [
        "42",
        r"C:\AHK\AutoHotkey64.exe",
        str(tmp_path / "app" / "keeper.ahk"),
        str(tmp_path / "app" / "main.ahk"),
        linux_root,
        str(tmp_path / "update-error.txt"),
    ]
    script = command[2]
    assert "sys.path.insert(0, linux_root)" in script
    assert "from workshortcuts.updatecheck import finish_windows_release" in script
    assert "open(error_path" in script
    assert "PYTHONPATH" not in script


def test_install_holder_needles_include_sc_tool_launcher_and_the_editor(tmp_path):
    root = tmp_path / "app"
    needles = updatecheck._install_holder_needles(root, str(root / "keeper.ahk"))
    assert str(root / "keeper.ahk") in needles
    assert str(root / "main.ahk") in needles
    assert str(root / "ScToolLauncher" / "ScToolLauncher.ahk") in needles
    assert str(root / "gui" / "launch.py") in needles
    assert "gui\\launch.py" in needles or "gui/launch.py" in needles


def test_rename_with_retry_retries_before_succeeding(tmp_path, monkeypatch):
    src = tmp_path / "app"
    dest = tmp_path / "app.prev"
    src.mkdir()
    sleeps: list[float] = []
    monkeypatch.setattr(updatecheck.time, "sleep", lambda seconds: sleeps.append(seconds))
    attempts = {"n": 0}
    real_rename = Path.rename

    def flaky(self, target):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise OSError(13, "busy")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", flaky)
    updatecheck._rename_with_retry(src, dest, attempts=6, delay_s=0.4)
    assert dest.is_dir() and not src.exists()
    assert attempts["n"] == 3
    assert sleeps == [0.4, 0.4]


def test_rename_with_retry_raises_after_exhausting_attempts(tmp_path, monkeypatch):
    src = tmp_path / "app"
    dest = tmp_path / "app.prev"
    src.mkdir()
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)

    def always_busy(self, _target):
        raise OSError(13, "busy")

    monkeypatch.setattr(Path, "rename", always_busy)
    with pytest.raises(OSError, match="busy"):
        updatecheck._rename_with_retry(src, dest, attempts=3, delay_s=0.1)


def test_finish_windows_release_stops_sc_tool_launcher_and_restarts_it(tmp_path, monkeypatch):
    install = tmp_path / "app"
    staging = tmp_path / "app.next"
    install.mkdir()
    staging.mkdir()
    (install / "old.txt").write_text("old", encoding="utf-8")
    (staging / "linux" / "workshortcuts").mkdir(parents=True)
    (staging / "linux" / "workshortcuts" / "marker.py").write_text("new\n", encoding="utf-8")
    (staging / "ScToolLauncher").mkdir()
    (staging / "ScToolLauncher" / "ScToolLauncher.ahk").write_text("; launcher\n", encoding="utf-8")
    (staging / "keeper.ahk").write_text("; keeper\n", encoding="utf-8")
    (staging / "main.ahk").write_text("; main\n", encoding="utf-8")
    record = tmp_path / "install.json"
    record.write_text(
        json.dumps({"sha": "aaa", "branch": "main", "origin": "https://github.com/monobrau/work_ahk"}),
        encoding="utf-8",
    )
    pending = tmp_path / "update-pending.json"
    pending.write_text(
        json.dumps({"sha": "bbb", "current": str(install), "staging": str(staging)}) + "\n",
        encoding="utf-8",
    )
    keeper = str(install / "keeper.ahk")
    main = str(install / "main.ahk")
    sc = str(install / "ScToolLauncher" / "ScToolLauncher.ahk")
    stopped: list[tuple[str, ...]] = []
    started: list[list[str]] = []
    monkeypatch.setattr(updatecheck, "REPO_ROOT", install)
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(updatecheck.os, "chdir", lambda _path: None)
    monkeypatch.setattr(
        updatecheck,
        "_command_line_contains",
        lambda needle, lines=None: "ScToolLauncher.ahk" in needle.replace("\\", "/"),
    )
    monkeypatch.setattr(
        updatecheck,
        "_stop_install_holders",
        lambda root, *extra: stopped.append((str(root),) + extra),
    )
    monkeypatch.setattr(updatecheck, "_sc_tool_launcher_enabled", lambda: True)
    monkeypatch.setattr(
        updatecheck.subprocess,
        "run",
        lambda *args, **kwargs: mock.Mock(returncode=0),
    )

    def capture_popen(argv, **kwargs):
        started.append(list(argv))
        return mock.Mock()

    monkeypatch.setattr(updatecheck.subprocess, "Popen", capture_popen)

    updatecheck.finish_windows_release(
        "99",
        r"C:\AHK\AutoHotkey64.exe",
        keeper,
        main,
    )

    assert stopped and sc in updatecheck._install_holder_needles(install, keeper, main)
    assert str(stopped[0][0]) == str(install)
    assert not pending.exists()
    assert (install / "linux" / "workshortcuts" / "marker.py").is_file()
    assert json.loads(record.read_text(encoding="utf-8"))["sha"] == "bbb"
    assert any(argv[:3] == [r"C:\AHK\AutoHotkey64.exe", "/restart", keeper] for argv in started)
    assert any(argv[:3] == [r"C:\AHK\AutoHotkey64.exe", "/restart", main] for argv in started)
    assert any(
        argv == [r"C:\AHK\AutoHotkey64.exe", str(install / "ScToolLauncher" / "ScToolLauncher.ahk")]
        for argv in started
    )


def _pending_swap_trees(tmp_path):
    install = tmp_path / "app"
    staging = tmp_path / "app.next"
    install.mkdir()
    staging.mkdir()
    (staging / "linux" / "workshortcuts").mkdir(parents=True)
    (staging / "linux" / "workshortcuts" / "marker.py").write_text("new\n", encoding="utf-8")
    (staging / "ScToolLauncher").mkdir()
    (staging / "ScToolLauncher" / "ScToolLauncher.ahk").write_text("; launcher\n", encoding="utf-8")
    record = tmp_path / "install.json"
    record.write_text(
        json.dumps({"sha": "aaa", "branch": "main", "origin": "https://github.com/monobrau/work_ahk"}),
        encoding="utf-8",
    )
    pending = tmp_path / "update-pending.json"
    pending.write_text(
        json.dumps({"sha": "bbb", "current": str(install), "staging": str(staging)}) + "\n",
        encoding="utf-8",
    )
    return install, staging, record, pending


def test_finish_windows_release_skips_sc_restart_when_disabled(tmp_path, monkeypatch):
    install, _staging, record, pending = _pending_swap_trees(tmp_path)
    started: list[list[str]] = []
    monkeypatch.setattr(updatecheck, "REPO_ROOT", install)
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(updatecheck.os, "chdir", lambda _path: None)
    monkeypatch.setattr(updatecheck, "_command_line_contains", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(updatecheck, "_stop_install_holders", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(updatecheck, "_sc_tool_launcher_enabled", lambda: False)
    monkeypatch.setattr(updatecheck.subprocess, "run", lambda *args, **kwargs: mock.Mock(returncode=0))
    monkeypatch.setattr(
        updatecheck.subprocess,
        "Popen",
        lambda argv, **kwargs: started.append(list(argv)) or mock.Mock(),
    )
    updatecheck.finish_windows_release("1", r"C:\AHK\AutoHotkey64.exe", str(install / "keeper.ahk"), "")
    assert not any("ScToolLauncher.ahk" in " ".join(argv) for argv in started)


def test_finish_windows_release_skips_sc_restart_when_it_was_not_running(tmp_path, monkeypatch):
    install, _staging, record, pending = _pending_swap_trees(tmp_path)
    started: list[list[str]] = []
    monkeypatch.setattr(updatecheck, "REPO_ROOT", install)
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(updatecheck.os, "chdir", lambda _path: None)
    monkeypatch.setattr(updatecheck, "_command_line_contains", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(updatecheck, "_stop_install_holders", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(updatecheck, "_sc_tool_launcher_enabled", lambda: True)
    monkeypatch.setattr(updatecheck.subprocess, "run", lambda *args, **kwargs: mock.Mock(returncode=0))
    monkeypatch.setattr(
        updatecheck.subprocess,
        "Popen",
        lambda argv, **kwargs: started.append(list(argv)) or mock.Mock(),
    )
    updatecheck.finish_windows_release("1", r"C:\AHK\AutoHotkey64.exe", str(install / "keeper.ahk"), "")
    assert not any("ScToolLauncher.ahk" in " ".join(argv) for argv in started)


def test_finish_windows_release_writes_update_error_when_swap_fails(tmp_path, monkeypatch):
    install = tmp_path / "app"
    install.mkdir()
    record = tmp_path / "install.json"
    record.write_text("{}\n", encoding="utf-8")
    pending = tmp_path / "update-pending.json"
    pending.write_text(
        json.dumps({"sha": "bbb", "current": str(install), "staging": str(tmp_path / "missing")}) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(updatecheck.os, "chdir", lambda _path: None)
    monkeypatch.setattr(updatecheck, "_command_line_contains", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(updatecheck, "_stop_install_holders", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(updatecheck.subprocess, "run", lambda *args, **kwargs: mock.Mock(returncode=0))
    monkeypatch.setattr(updatecheck.subprocess, "Popen", lambda *args, **kwargs: mock.Mock())
    updatecheck.finish_windows_release("1", "", str(install / "keeper.ahk"), "")
    error = tmp_path / "update-error.txt"
    assert error.is_file() and error.read_text(encoding="utf-8")


def test_windows_restart_after_update_launches_finish_helper(tmp_path):
    if keeperqt is None:
        return
    app = mock.Mock()
    record = tmp_path / "install.json"
    record.write_text("{}\n", encoding="utf-8")
    pending = tmp_path / "update-pending.json"
    pending.write_text("{}\n", encoding="utf-8")
    with (
        mock.patch.object(keeperqt.subprocess, "Popen") as popen,
        mock.patch.object(keeperqt.os, "getppid", return_value=777),
        mock.patch.object(updatecheck, "pending_release", return_value=True),
        mock.patch.object(updatecheck, "windows_shortcuts", return_value=(r"C:\AHK\AutoHotkey64.exe", str(tmp_path / "main.ahk"))),
        mock.patch.object(updatecheck, "windows_finish_command", wraps=updatecheck.windows_finish_command) as finish_cmd,
        mock.patch.object(app_paths, "install_record_path", lambda: record),
        mock.patch.object(updatecheck, "_pending_path", lambda: pending),
    ):
        keeperqt.KeeperApp._restart_windows(app, shortcuts_too=True)
    finish_cmd.assert_called_once()
    command = popen.call_args.args[0]
    assert command[1] == "-c"
    assert "sys.path.insert(0, linux_root)" in command[2]
    assert command[3] == "777"

def _https_install(tmp_path, sha="a" * 40, origin="https://github.com/monobrau/work_ahk.git"):
    """An installed copy with no git and no gh: only the plain HTTPS fallback can update it."""
    installed = tmp_path / "workshortcuts"
    installed.mkdir()
    (installed / "linux" / "workshortcuts").mkdir(parents=True)
    (installed / "linux" / "workshortcuts" / "marker.py").write_text("old\n", encoding="utf-8")
    (installed / "stale.txt").write_text("stale\n", encoding="utf-8")
    record = tmp_path / "install.json"
    record.write_text(
        json.dumps({"sha": sha, "branch": "main", "origin": origin}),
        encoding="utf-8",
    )
    return installed, record


def _tarball_bytes(prefix: str, files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(f"{prefix}/{name}")
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


class _HttpsInstall:
    """Patch an installed copy so only the plain HTTPS fallback can talk to GitHub."""

    def __init__(self, installed, record, urlopen):
        self._stack = mock.patch.multiple(
            updatecheck,
            REPO_ROOT=installed,
            _gh_executable=mock.Mock(return_value=None),
        )
        self._paths = (
            mock.patch.object(app_paths, "install_root", lambda: installed.resolve()),
            mock.patch.object(app_paths, "install_record_path", lambda: record),
            mock.patch("workshortcuts.updatecheck.shutil.which", return_value=None),
            mock.patch("urllib.request.urlopen", urlopen),
        )

    def __enter__(self):
        self._stack.__enter__()
        self._entered = [p.__enter__() for p in self._paths]
        return self

    def __exit__(self, *exc):
        for p in reversed(self._paths):
            p.__exit__(*exc)
        return self._stack.__exit__(*exc)


def _url_response(body: bytes):
    handle = mock.Mock()
    handle.read = mock.Mock(return_value=body)
    handle.status = 200
    handle.__enter__ = mock.Mock(return_value=handle)
    handle.__exit__ = mock.Mock(return_value=False)
    return handle


def test_https_fallback_reports_up_to_date_without_git_or_gh(tmp_path):
    sha = "a" * 40
    installed, record = _https_install(tmp_path, sha=sha)
    tip_payload = json.dumps({"sha": sha}).encode()

    def urlopen(request, timeout=30):
        assert request.get_header("User-agent") or request.headers.get("User-agent")
        assert "/commits/main" in request.full_url
        return _url_response(tip_payload)

    with _HttpsInstall(installed, record, urlopen):
        status = updatecheck.check()
        assert (status.behind, status.ahead, status.head, status.subjects) == (0, 0, sha, ())
        assert updatecheck.apply() == []


def test_https_fallback_check_and_apply_when_behind(tmp_path):
    local = "b" * 40
    tip = "c" * 40
    installed, record = _https_install(tmp_path, sha=local)
    archive = _tarball_bytes(
        f"monobrau-work_ahk-{tip}",
        {
            "linux/workshortcuts/marker.py": b"new\n",
            "linux/workshortcuts/added.py": b"add\n",
            "run.sh": b"#!/bin/sh\n",
        },
    )
    compare = {
        "ahead_by": 2,
        "behind_by": 0,
        "commits": [
            {"commit": {"message": "Fix the thing\n\nbody"}},
            {"commit": {"message": "Add the other thing"}},
        ],
    }
    calls: list[str] = []

    def urlopen(request, timeout=30):
        url = request.full_url
        calls.append(url)
        headers = {k.lower(): v for k, v in request.header_items()}
        assert "user-agent" in headers
        assert headers.get("accept", "").startswith("application/")
        if "/commits/main" in url:
            body = json.dumps({"sha": tip}).encode()
        elif f"/compare/{local}...main" in url:
            body = json.dumps(compare).encode()
        elif f"/tarball/{tip}" in url:
            body = archive
        else:
            raise AssertionError(url)
        return _url_response(body)

    with _HttpsInstall(installed, record, urlopen):
        status = updatecheck.check()
        assert (status.behind, status.ahead, status.head) == (2, 0, tip)
        assert status.subjects == ("Add the other thing", "Fix the thing")
        changed = updatecheck.apply()
        assert "linux/workshortcuts/marker.py" in changed
        assert "linux/workshortcuts/added.py" in changed
        assert "stale.txt" in changed
    assert (installed / "linux" / "workshortcuts" / "marker.py").read_text(encoding="utf-8") == "new\n"
    assert (installed / "linux" / "workshortcuts" / "added.py").read_text(encoding="utf-8") == "add\n"
    assert not (installed / "stale.txt").exists()
    assert not (installed / ".git").exists()
    saved = json.loads(record.read_text(encoding="utf-8"))
    assert saved["sha"] == tip and saved["previous"] == local and saved["branch"] == "main"
    assert any("/tarball/" in url for url in calls)


def test_https_fallback_refuses_when_install_is_ahead(tmp_path):
    local = "d" * 40
    tip = "e" * 40
    installed, record = _https_install(tmp_path, sha=local)

    def urlopen(request, timeout=30):
        url = request.full_url
        if "/commits/main" in url:
            body = json.dumps({"sha": tip}).encode()
        elif "/compare/" in url:
            # Pure ahead: remote has nothing we lack, but we have commits it lacks.
            body = json.dumps({
                "status": "behind",
                "ahead_by": 0,
                "behind_by": 1,
                "commits": [],
            }).encode()
        else:
            raise AssertionError(url)
        return _url_response(body)

    with _HttpsInstall(installed, record, urlopen):
        status = updatecheck.check()
        assert (status.behind, status.ahead) == (0, 1)
        with pytest.raises(updatecheck.UpdateError, match="Could not update"):
            updatecheck.apply()
    assert (installed / "stale.txt").is_file()


def test_https_fallback_maps_http_and_network_errors(tmp_path):
    import urllib.error

    installed, record = _https_install(tmp_path)

    def rate_limited(request, timeout=30):
        raise urllib.error.HTTPError(
            request.full_url, 403, "rate limit", hdrs=None, fp=io.BytesIO(b'{"message":"API rate limit exceeded"}')
        )

    with _HttpsInstall(installed, record, rate_limited):
        with pytest.raises(updatecheck.UpdateError, match=r"[Rr]ate limit|GitHub|too many"):
            updatecheck.check()

    def offline(request, timeout=30):
        raise urllib.error.URLError("Name or service not known")

    with _HttpsInstall(installed, record, offline):
        with pytest.raises(updatecheck.UpdateError, match=r"[Oo]ffline|network|resolve|reach"):
            updatecheck.check()

    def not_found(request, timeout=30):
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", hdrs=None, fp=io.BytesIO(b""))

    with _HttpsInstall(installed, record, not_found):
        with pytest.raises(updatecheck.UpdateError, match=r"GitHub|HTTP|not find|could not"):
            updatecheck.check()


def test_https_fallback_still_enforces_pinned_origin(tmp_path, monkeypatch):
    monkeypatch.setattr(
        updatecheck,
        "PINNED_ORIGINS",
        ("https://github.com/monobrau/work_ahk",),
    )
    installed, record = _https_install(tmp_path, origin="https://github.com/someone/else.git")

    def urlopen(request, timeout=30):
        raise AssertionError("must not call GitHub for a foreign origin")

    with _HttpsInstall(installed, record, urlopen):
        with pytest.raises(updatecheck.UpdateError, match="origin"):
            updatecheck.check()


def test_local_install_path_classifier_allowlist():
    assert updatecheck.is_local_install_path("main.ahk")
    assert updatecheck.is_local_install_path("keeper.ahk")
    assert updatecheck.is_local_install_path("lib/config.ahk")
    assert updatecheck.is_local_install_path("linux/workshortcuts/updatecheck.py")
    assert updatecheck.is_local_install_path("linux/gui/launch.py")
    assert updatecheck.is_local_install_path("ScToolLauncher/ScToolLauncher.ahk")
    assert updatecheck.is_local_install_path("ScToolLauncher/local-defaults.ini")
    assert updatecheck.is_local_install_path("install-windows.ps1")
    assert updatecheck.is_local_install_path("install-windows.cmd")
    assert updatecheck.is_local_install_path("config.ini.example")
    assert updatecheck.is_local_install_path("VulnSoftwareUpdate/Update-VulnSoftware.ps1")
    assert updatecheck.is_local_install_path("linux/requirements-windows.txt")


def test_local_install_path_classifier_rejects_remote_fetched_scripts():
    assert not updatecheck.is_local_install_path("NemesIIS/Repair-NemesIIS.ps1")
    assert not updatecheck.is_local_install_path("NemesIIS/ScreenConnect-Commands.ps1")
    assert not updatecheck.is_local_install_path("NemesIIS/Automate-Commands.ps1")
    assert not updatecheck.is_local_install_path("DotNetUpdate/Update-DotNet.ps1")
    assert not updatecheck.is_local_install_path("VulnSoftwareUpdate/Invoke-Something.ps1")
    assert not updatecheck.is_local_install_path("README.md")
    assert not updatecheck.is_local_install_path("docs/VULN-RESPONSE.md")


def test_affects_local_install_any_match():
    assert updatecheck.affects_local_install(["NemesIIS/Repair-NemesIIS.ps1", "main.ahk"])
    assert not updatecheck.affects_local_install(
        ["NemesIIS/Repair-NemesIIS.ps1", "DotNetUpdate/Update-DotNet.ps1"]
    )
    assert not updatecheck.affects_local_install([])


def test_release_check_silently_advances_when_only_remote_scripts_changed(tmp_path):
    local = "a" * 40
    tip = "b" * 40
    installed, record = _https_install(tmp_path, sha=local)
    compare = {
        "status": "ahead",
        "ahead_by": 1,
        "behind_by": 0,
        "commits": [{"commit": {"message": "NemesIIS only\n"}}],
        "files": [{"filename": "NemesIIS/Repair-NemesIIS.ps1"}],
    }

    def urlopen(request, timeout=30):
        url = request.full_url
        if f"/commits/main" in url:
            return _url_response(json.dumps({"sha": tip}).encode())
        if f"/compare/{local}...main" in url:
            return _url_response(json.dumps(compare).encode())
        raise AssertionError(url)

    with _HttpsInstall(installed, record, urlopen):
        status = updatecheck.check()
        assert (status.behind, status.ahead, status.head) == (0, 0, tip)
        saved = json.loads(record.read_text(encoding="utf-8"))
        assert saved["sha"] == local
        assert saved["last_checked_sha"] == tip


def test_release_check_offers_update_when_local_path_changed(tmp_path):
    local = "c" * 40
    tip = "d" * 40
    installed, record = _https_install(tmp_path, sha=local)
    compare = {
        "status": "ahead",
        "ahead_by": 2,
        "behind_by": 0,
        "commits": [
            {"commit": {"message": "Fix updater\n"}},
            {"commit": {"message": "NemesIIS\n"}},
        ],
        "files": [
            {"filename": "NemesIIS/Repair-NemesIIS.ps1"},
            {"filename": "linux/workshortcuts/updatecheck.py"},
        ],
    }

    def urlopen(request, timeout=30):
        url = request.full_url
        if "/commits/main" in url:
            return _url_response(json.dumps({"sha": tip}).encode())
        if f"/compare/{local}...main" in url:
            return _url_response(json.dumps(compare).encode())
        raise AssertionError(url)

    with _HttpsInstall(installed, record, urlopen):
        status = updatecheck.check()
        assert status.behind == 2 and status.head == tip
        saved = json.loads(record.read_text(encoding="utf-8"))
        assert saved["sha"] == local
        assert not saved.get("last_checked_sha")


def test_swap_release_falls_back_to_mirror_when_rename_denied(tmp_path, monkeypatch):
    current = tmp_path / "app"
    staging = tmp_path / "app.next"
    current.mkdir()
    staging.mkdir()
    (current / "old.txt").write_text("old", encoding="utf-8")
    (current / "__pycache__").mkdir()
    (current / "__pycache__" / "x.pyc").write_text("pyc", encoding="utf-8")
    (staging / "linux" / "workshortcuts").mkdir(parents=True)
    (staging / "linux" / "workshortcuts" / "new.py").write_text("new\n", encoding="utf-8")
    (staging / "fresh.txt").write_text("fresh", encoding="utf-8")
    (staging / "__pycache__").mkdir()
    (staging / "__pycache__" / "skip.pyc").write_text("skip", encoding="utf-8")
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)

    def deny_rename(self, target):
        raise OSError(13, "Access is denied")

    monkeypatch.setattr(Path, "rename", deny_rename)
    changed = updatecheck.swap_release(current, staging)
    assert (current / "fresh.txt").read_text(encoding="utf-8") == "fresh"
    assert (current / "linux" / "workshortcuts" / "new.py").is_file()
    assert not (current / "__pycache__" / "skip.pyc").exists()
    previous = tmp_path / "app.prev"
    assert previous.is_dir()
    assert (previous / "old.txt").read_text(encoding="utf-8") == "old"
    assert "fresh.txt" in changed or "linux/workshortcuts/new.py" in changed


def test_finish_windows_release_kills_without_tree_flag(tmp_path, monkeypatch):
    install, staging, record, pending = _pending_swap_trees(tmp_path)
    (staging / "keeper.ahk").write_text("; k\n", encoding="utf-8")
    (staging / "main.ahk").write_text("; m\n", encoding="utf-8")
    kills: list[list[str]] = []
    monkeypatch.setattr(updatecheck, "REPO_ROOT", install)
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(updatecheck.os, "chdir", lambda _path: None)
    monkeypatch.setattr(updatecheck, "_command_line_contains", lambda *_a, **_k: False)
    monkeypatch.setattr(updatecheck, "_stop_install_holders", lambda *_a, **_k: None)
    monkeypatch.setattr(updatecheck, "_wait_install_holders_gone", lambda *_a, **_k: None)
    monkeypatch.setattr(updatecheck, "_sc_tool_launcher_enabled", lambda: False)

    def capture_run(argv, **kwargs):
        if argv and argv[0] == "taskkill":
            kills.append(list(argv))
        return mock.Mock(returncode=0)

    monkeypatch.setattr(updatecheck.subprocess, "run", capture_run)
    monkeypatch.setattr(updatecheck.subprocess, "Popen", lambda *a, **k: mock.Mock())
    updatecheck.finish_windows_release("42", r"C:\AHK\AutoHotkey64.exe", str(install / "keeper.ahk"), str(install / "main.ahk"))
    assert kills, "expected a taskkill of the daemon pid"
    assert all("/T" not in argv for argv in kills)
    assert any("/PID" in argv and "42" in argv for argv in kills)


def test_windows_finish_command_uses_breakaway_from_job(tmp_path, monkeypatch):
    record = tmp_path / "install.json"
    record.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    flags = updatecheck.windows_detached_creationflags()
    assert flags & 0x01000000  # CREATE_BREAKAWAY_FROM_JOB
    assert flags & 0x08000000  # CREATE_NO_WINDOW
    assert flags & 0x00000008  # DETACHED_PROCESS


def test_resume_pending_release_completes_when_staging_is_ready(tmp_path, monkeypatch):
    install, staging, record, pending = _pending_swap_trees(tmp_path)
    (staging / "keeper.ahk").write_text("; k\n", encoding="utf-8")
    monkeypatch.setattr(updatecheck, "REPO_ROOT", install)
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    assert updatecheck.resume_pending_release() is True
    assert not pending.exists()
    assert (install / "linux" / "workshortcuts" / "marker.py").is_file()
    assert json.loads(record.read_text(encoding="utf-8"))["sha"] == "bbb"
    assert json.loads(record.read_text(encoding="utf-8"))["previous"] == "aaa"


def test_resume_pending_release_skips_incomplete_staging(tmp_path, monkeypatch):
    install = tmp_path / "app"
    staging = tmp_path / "app.next"
    install.mkdir()
    staging.mkdir()
    (staging / "readme.txt").write_text("incomplete", encoding="utf-8")
    record = tmp_path / "install.json"
    record.write_text(json.dumps({"sha": "aaa", "branch": "main", "origin": "https://github.com/monobrau/work_ahk"}), encoding="utf-8")
    pending = tmp_path / "update-pending.json"
    pending.write_text(json.dumps({"sha": "bbb", "current": str(install), "staging": str(staging)}) + "\n", encoding="utf-8")
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    assert updatecheck.resume_pending_release() is False
    assert pending.exists()
    assert json.loads(record.read_text(encoding="utf-8"))["sha"] == "aaa"


def test_finish_windows_release_leaves_old_app_when_swap_fails(tmp_path, monkeypatch):
    install = tmp_path / "app"
    install.mkdir()
    (install / "keep.txt").write_text("keep", encoding="utf-8")
    record = tmp_path / "install.json"
    record.write_text(json.dumps({"sha": "aaa", "branch": "main", "origin": "o"}), encoding="utf-8")
    pending = tmp_path / "update-pending.json"
    pending.write_text(
        json.dumps({"sha": "bbb", "current": str(install), "staging": str(tmp_path / "missing")}) + "\n",
        encoding="utf-8",
    )
    logs: list[str] = []
    monkeypatch.setattr(app_paths, "install_record_path", lambda: record)
    monkeypatch.setattr(updatecheck, "_pending_path", lambda: pending)
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(updatecheck.os, "chdir", lambda _path: None)
    monkeypatch.setattr(updatecheck, "_command_line_contains", lambda *_a, **_k: False)
    monkeypatch.setattr(updatecheck, "_stop_install_holders", lambda *_a, **_k: None)
    monkeypatch.setattr(updatecheck, "_wait_install_holders_gone", lambda *_a, **_k: None)
    monkeypatch.setattr(updatecheck, "_update_log", lambda msg: logs.append(msg))
    monkeypatch.setattr(updatecheck.subprocess, "run", lambda *a, **k: mock.Mock(returncode=0))
    monkeypatch.setattr(updatecheck.subprocess, "Popen", lambda *a, **k: mock.Mock())
    updatecheck.finish_windows_release("1", "", str(install / "keeper.ahk"), "")
    assert (install / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert pending.exists()
    assert json.loads(record.read_text(encoding="utf-8"))["sha"] == "aaa"
    assert any("fail" in line.lower() or "error" in line.lower() for line in logs)
    assert (tmp_path / "update-error.txt").is_file()


def test_changed_files_from_compare_treats_github_cap_as_unknown():
    under = {"files": [{"filename": f"remote/{i}.ps1"} for i in range(299)]}
    assert updatecheck._changed_files_from_compare(under) is not None
    assert len(updatecheck._changed_files_from_compare(under)) == 299
    capped = {"files": [{"filename": f"remote/{i}.ps1"} for i in range(300)]}
    assert updatecheck._changed_files_from_compare(capped) is None
    assert updatecheck._changed_files_from_compare({"files": []}) == []
    assert updatecheck._changed_files_from_compare({}) is None


def test_release_check_offers_update_when_compare_file_list_is_capped(tmp_path):
    local = "e" * 40
    tip = "f" * 40
    installed, record = _https_install(tmp_path, sha=local)
    compare = {
        "status": "ahead",
        "ahead_by": 1,
        "behind_by": 0,
        "commits": [{"commit": {"message": "Huge tree\n"}}],
        "files": [{"filename": f"DotNetUpdate/f{i}.ps1"} for i in range(300)],
    }

    def urlopen(request, timeout=30):
        url = request.full_url
        if "/commits/main" in url:
            return _url_response(json.dumps({"sha": tip}).encode())
        if f"/compare/{local}...main" in url:
            return _url_response(json.dumps(compare).encode())
        raise AssertionError(url)

    with _HttpsInstall(installed, record, urlopen):
        status = updatecheck.check()
        assert status.behind == 1 and status.head == tip
        saved = json.loads(record.read_text(encoding="utf-8"))
        assert saved["sha"] == local
        assert not saved.get("last_checked_sha")


def test_wait_install_holders_gone_excludes_this_process(tmp_path, monkeypatch):
    install = tmp_path / "app"
    install.mkdir()
    keeper = str(install / "keeper.ahk")
    polls: list[set[int] | frozenset[int] | None] = []

    def fake_lines(*, exclude_pids=None):
        polls.append(exclude_pids)
        # Only the helper itself would match; with exclude it looks empty.
        if exclude_pids and os.getpid() in exclude_pids:
            return []
        return [f"python -c finish {keeper}"]

    monkeypatch.setattr(updatecheck, "_windows_command_lines", fake_lines)
    monkeypatch.setattr(updatecheck.time, "sleep", lambda _seconds: None)
    updatecheck._wait_install_holders_gone(install, keeper, timeout_s=2.0, poll_s=0.1)
    assert polls and polls[0] and os.getpid() in polls[0]
