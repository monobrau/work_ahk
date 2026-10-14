from pathlib import Path
from unittest import mock

from workshortcuts import screenconnect_cad
from workshortcuts.keeperfill import WindowInfo
from workshortcuts.keeperservice import KeeperService, NotifyHooks


class _Config:
    def get(self, section, key, default=""):
        return default

    def get_int(self, section, key, default=0):
        return default


def _run(result_text, returncode=0):
    """press_ctrl_alt_del with a fake `java` that writes `result_text` (or nothing) to the result file."""

    def fake_run(command, **kwargs):
        if result_text is not None:
            Path(command[-1]).write_text(result_text, encoding="utf-8")
        return mock.Mock(returncode=returncode, stderr="")

    with mock.patch.object(screenconnect_cad, "viewer_pid", return_value=4242), \
            mock.patch.object(screenconnect_cad.shutil, "which", return_value="/usr/bin/java"), \
            mock.patch.object(screenconnect_cad, "build_jar", return_value=Path("/tmp/x.jar")), \
            mock.patch.object(screenconnect_cad.subprocess, "run", side_effect=fake_run) as run:
        return screenconnect_cad.press_ctrl_alt_del(100), run


def test_a_clicked_button_is_success_and_the_helper_gets_the_viewer_pid():
    (done, message), run = _run("clicked JButton")
    assert done and "Sent Ctrl+Alt+Del" in message
    command = run.call_args.args[0]
    assert command[:4] == ["/usr/bin/java", "-cp", "/tmp/x.jar", "ScreenConnectCad"] and command[4] == "4242"


def test_a_viewer_without_the_button_or_a_failed_attach_is_reported_not_claimed_sent():
    assert _run("not found")[0][0] is False
    assert _run(None, returncode=1)[0][0] is False
    assert _run("")[0][0] is False


def test_missing_java_or_viewer_is_explained():
    with mock.patch.object(screenconnect_cad, "viewer_pid", return_value=0):
        done, message = screenconnect_cad.press_ctrl_alt_del(0)
    assert not done and "viewer process" in message
    with mock.patch.object(screenconnect_cad, "viewer_pid", return_value=7), \
            mock.patch.object(screenconnect_cad.shutil, "which", return_value=None):
        done, message = screenconnect_cad.press_ctrl_alt_del(7)
    assert not done and "JDK" in message


def test_viewer_pid_prefers_the_window_and_falls_back_to_the_only_java_viewer():
    cmdlines = {10: "java -jar /opt/connectwisecontrol-x/ScreenConnect.Client.jar", 11: "firefox", 12: "java -jar other.jar"}
    with mock.patch.object(screenconnect_cad, "_is_screenconnect_java", side_effect=lambda pid: pid == 10), \
            mock.patch.object(screenconnect_cad, "_pids", return_value=list(cmdlines)):
        assert screenconnect_cad.viewer_pid(10) == 10
        assert screenconnect_cad.viewer_pid(11) == 10  # the window is not the viewer; there is exactly one
        assert screenconnect_cad.viewer_pid(0) == 10
    with mock.patch.object(screenconnect_cad, "_is_screenconnect_java", return_value=True), \
            mock.patch.object(screenconnect_cad, "_pids", return_value=[1, 2]):
        assert screenconnect_cad.viewer_pid(0) == 0  # two viewers: do not guess


def test_the_linux_hotkey_presses_the_viewer_button_instead_of_typing_ctrl_alt_home():
    shown = []
    NotifyHooks.notify = lambda title, body: shown.append(body)
    try:
        service = KeeperService(_Config())
        handler = mock.Mock(windows=None, dialogs=mock.Mock(), injector=mock.Mock())
        service._remember_target = lambda h: None
        service._emit_steps = mock.Mock()
        service._window = lambda h: WindowInfo(caption="Contoso", resource_name="com-screenconnect-client", pid=555)
        with mock.patch("workshortcuts.keeperservice.press_ctrl_alt_del", return_value=(True, "Sent Ctrl+Alt+Del to the ScreenConnect session")) as press:
            service.send_ctrl_alt_del(handler)
        press.assert_called_once_with(555)
        service._emit_steps.assert_not_called()
        assert shown[-1] == "Sent Ctrl+Alt+Del to the ScreenConnect session"
    finally:
        NotifyHooks.notify = None
