import os
import tempfile
import threading
import types
from multiprocessing import AuthenticationError
from pathlib import Path
from unittest import mock

from workshortcuts import keeperservice
from workshortcuts.keeperservice import KeeperService, NotifyHooks, _is_security_prompt, note_chord_window
from workshortcuts.keeperui import KeeperUI
from workshortcuts.keeper_win import CommandServer, _split_command, load_key, make_dispatch, send_command
from workshortcuts.keeperfill import VaultRecord, WindowInfo


class _Config:
    def get(self, section, key, default=""):
        return default

    def get_int(self, section, key, default=0):
        return default


def test_the_character_delay_is_clamped_and_only_written_when_it_changes():
    saved: dict[str, str] = {}

    class Config:
        def get_int(self, section, key, default=0):
            return int(saved.get(key, default))

        def set_value(self, section, key, value):
            saved[key] = str(value)

    service = KeeperService.__new__(KeeperService)
    service._config = Config()
    assert service.ui_key_delay_ms() == 35 and service._key_delay_s() == 0.035
    assert service.ui_set_key_delay_ms(50) == 50 and saved["key_delay_ms"] == "50"
    assert service._key_delay_s() == 0.05
    assert service.ui_set_key_delay_ms(50) == 50 and saved == {"key_delay_ms": "50"}
    assert service.ui_set_key_delay_ms(-5) == 0
    assert service.ui_set_key_delay_ms(9000) == 70
    assert service.ui_set_key_delay_ms("fast") == 70  # not a number, so the saved value stays
    assert saved["key_delay_ms"] == "70"


def _server(dispatch, key=b"k" * 32):
    path = os.path.join(tempfile.mkdtemp(), "keeper.sock")
    server = CommandServer(path, key, dispatch, family="AF_UNIX")
    server.start()
    return server, path


def test_a_command_reaches_the_daemon_and_is_answered():
    seen = []
    server, path = _server(lambda command: seen.append(command) or "ok")
    try:
        assert send_command("password", path, b"k" * 32, "AF_UNIX") == "ok"
    finally:
        server.close()
    assert seen == ["password"]


def test_a_sender_without_the_key_is_refused_and_nothing_runs():
    seen = []
    server, path = _server(lambda command: seen.append(command) or "ok")
    try:
        try:
            send_command("password", path, b"x" * 32, "AF_UNIX")
        except AuthenticationError:
            pass
        else:
            raise AssertionError("expected the wrong key to be refused")
        assert send_command("totp", path, b"k" * 32, "AF_UNIX") == "ok"  # the daemon carries on
    finally:
        server.close()
    assert seen == ["totp"]


def test_dispatch_runs_the_matching_action_and_rejects_anything_else():
    keeper = mock.Mock()
    handler = object()
    done = threading.Event()
    keeper.fill_field.side_effect = lambda h, which: done.set()
    dispatch = make_dispatch(keeper, handler)
    assert dispatch("password") == "ok"
    assert done.wait(2)
    keeper.fill_field.assert_called_once_with(handler, "password")
    assert dispatch("rm -rf") == "error: unknown command"
    keeper.fill_field.assert_called_once()


def test_every_hotkey_command_is_wired():
    keeper = mock.Mock()
    dispatch = make_dispatch(keeper, object())
    for command in ("search", "open", "username", "password", "totp", "url", "paste", "toggle", "ctrlaltdel"):
        assert dispatch(command) == "ok"


def test_a_missing_or_zero_window_id_is_treated_as_no_chord_window():
    assert _split_command("search") == ("search", None)
    assert _split_command("search ") == ("search", None)
    assert _split_command("search 0") == ("search", None)
    assert _split_command("password 42") == ("password", 42)
    assert _split_command("totp 0x2a") == ("totp", 42)
    assert _split_command("url not-a-window") == ("url", None)


def test_keeper_fill_reads_the_active_window_without_throwing_when_none_is_focused():
    source = (Path(__file__).resolve().parents[2] / "lib" / "keeper_fill.ahk").read_text(encoding="utf-8")
    command = source.split("static Command(", 1)[1].split("\n    static ", 1)[0]
    assert 'WinGetID("A")' not in command
    assert 'WinExist("A")' in command
    assert "workshortcuts.keeper_win send" in command


def test_dispatch_still_runs_when_the_hotkey_had_no_active_window():
    keeper = mock.Mock()
    handler = object()
    done = threading.Event()
    seen = []

    def fill(h, which):
        seen.append((h, which, keeperservice.chord_window()))
        done.set()

    keeper.fill_field.side_effect = fill
    dispatch = make_dispatch(keeper, handler)
    assert dispatch("password 0") == "ok"
    assert done.wait(2)
    assert seen == [(handler, "password", None)]


def test_the_start_menu_command_opens_search():
    keeper = mock.Mock()
    handler = object()
    done = threading.Event()
    keeper.show_search.side_effect = lambda _handler: done.set()
    dispatch = make_dispatch(keeper, handler)
    assert dispatch("show") == "ok"
    assert done.wait(2)
    keeper.show_search.assert_called_once_with(handler)


def test_launch_opens_search_when_keeper_fill_is_already_running():
    from workshortcuts import keeper_win

    with mock.patch.object(keeper_win, "send_command", return_value="ok") as send, \
            mock.patch.object(keeper_win, "pipe_address", return_value="pipe"), \
            mock.patch.object(keeper_win, "load_key", return_value=b"k" * 16), \
            mock.patch.object(keeper_win, "data_dir"), \
            mock.patch.object(keeper_win, "_run_daemon") as run:
        assert keeper_win.launch() == 0
    send.assert_called_once()
    assert send.call_args.args[0] == "show"
    run.assert_not_called()


def test_launch_starts_keeper_fill_when_it_is_not_running():
    from workshortcuts import keeper_win

    with mock.patch.object(keeper_win, "send_command", side_effect=OSError), \
            mock.patch.object(keeper_win, "pipe_address", return_value="pipe"), \
            mock.patch.object(keeper_win, "load_key", return_value=b"k" * 16), \
            mock.patch.object(keeper_win, "data_dir"), \
            mock.patch.object(keeper_win, "_run_daemon", return_value=0) as run:
        assert keeper_win.launch() == 0
    run.assert_called_once_with(open_search=True)


def test_the_key_is_made_once_and_then_reused():
    path = os.path.join(tempfile.mkdtemp(), "keeper.key")
    first = load_key(__import__("pathlib").Path(path))
    assert len(first) == 32
    assert load_key(__import__("pathlib").Path(path)) == first


class _Windows:
    def __init__(self):
        self.now = 0
        self.ours = set()
        self.activated = []
        self.infos = {}
        self.pids = {}

    def foreground(self):
        return self.now

    def is_ours(self, hwnd):
        return hwnd in self.ours

    def same_process(self, left, right):
        return self.pids.get(left) == self.pids.get(right) and self.pids.get(left) not in (None, 0)

    def activate(self, hwnd):
        self.activated.append(hwnd)
        self.now = hwnd

    def info(self, hwnd=None):
        return self.infos.get(hwnd or self.now, WindowInfo())


class _Handler:
    session = "windows"

    def __init__(self):
        self.windows = _Windows()


def test_the_search_hotkey_opens_search_while_another_action_holds_the_lock():
    service = KeeperService(_Config())
    shown = []
    handler = _Handler()
    handler.keeper_ui = types.SimpleNamespace(running=True, toggle_search=lambda: shown.append("search"))
    assert service._busy.acquire(blocking=False)
    try:
        service.search_and_fill(handler)
    finally:
        service._busy.release()
    assert shown == ["search"]


def test_the_app_behind_the_panel_is_the_fill_target_and_focus_returns_to_it():
    service = KeeperService(_Config())
    handler = _Handler()
    handler.windows.now = 10  # the user's app
    service._remember_target(handler)
    assert service._target_xid == 10
    handler.windows.ours = {20}
    handler.windows.now = 20  # the panel took focus
    service._retarget(handler)
    assert handler.windows.activated == [10]
    handler.windows.now = 10
    service._retarget(handler)
    assert handler.windows.activated == [10]  # focus was already on the app


def test_rdp_chrome_returns_focus_to_the_session_window():
    service = KeeperService(_Config())
    handler = _Handler()
    handler.windows.pids = {10: 50, 11: 50, 12: 99}
    note_chord_window(10)
    try:
        handler.windows.now = 11  # the connection bar, same Remote Desktop process
        service._retarget(handler)
        assert handler.windows.activated == [10]
        assert handler.windows.now == 10
        handler.windows.activated.clear()
        handler.windows.now = 12  # a different program
        service._retarget(handler)
        assert handler.windows.activated == []
    finally:
        note_chord_window(None)


def test_a_windows_security_prompt_is_recognized_and_a_remote_desktop_window_is_not():
    assert _is_security_prompt(WindowInfo(resource_name="CredentialUIBroker.exe")) is True
    assert _is_security_prompt(WindowInfo(resource_class="Credential Dialog Xaml Host")) is True
    assert _is_security_prompt(WindowInfo(resource_name="mstsc.exe", resource_class="TscShellContainerClass")) is False


def test_window_matching_uses_the_app_not_our_panel():
    service = KeeperService(_Config())
    handler = _Handler()
    handler.windows.infos = {10: WindowInfo(caption="Zoom"), 20: WindowInfo(caption="Keeper Fill")}
    handler.windows.ours = {20}
    service._target_xid = 10
    handler.windows.now = 20
    assert service._window(handler).caption == "Zoom"
    handler.windows.now = 10
    assert service._window(handler).caption == "Zoom"


class _Typer:
    delay_s = 0.0

    def __init__(self):
        self.combos = []

    def release_modifiers(self):
        pass

    def tap_combo(self, names):
        self.combos.append(names)


def test_ctrl_alt_del_goes_to_screenconnect_as_its_ctrl_alt_home_shortcut_and_nowhere_else():
    shown = []
    NotifyHooks.notify = lambda title, body: shown.append(body)
    try:
        service = KeeperService(_Config())
        handler = _Handler()
        handler.injector = _Typer()
        handler.dialogs = mock.Mock()
        handler.windows.now = 10
        handler.windows.infos = {10: WindowInfo(caption="Notepad", resource_name="notepad.exe")}
        service.send_ctrl_alt_del(handler)
        assert handler.injector.combos == []
        assert "only sent to ScreenConnect" in shown[-1]
        handler.windows.infos = {10: WindowInfo(caption="Contoso PC", resource_name="ScreenConnect.WindowsClient.exe")}
        service.send_ctrl_alt_del(handler)
        assert handler.injector.combos == [["ctrl", "alt", "home"]]
        assert "Sent Ctrl+Alt+Del" in shown[-1]
    finally:
        NotifyHooks.notify = None


def test_paste_box_text_is_typed_with_or_without_an_open_record():
    shown = []
    NotifyHooks.notify = lambda title, body: shown.append(body)
    try:
        service = KeeperService(_Config())
        handler = _Handler()
        handler.dialogs = mock.Mock()
        typed = []
        service._wait_clear = lambda h: None
        service._emit_steps = lambda h, steps: typed.append([step.text for step in steps]) or True
        service.ui_set_paste_mode(True)  # unchecked, the paste key types the clipboard instead
        with mock.patch("workshortcuts.keeperservice.time.sleep"):
            service.fill_field(handler, "paste")
            assert typed == [] and "paste box" in handler.dialogs.message.call_args[0][1]
            service.ui_set_paste(r"msiexec /i C:\Temp\agent.msi /qn")
            service.fill_field(handler, "paste")  # no record is open
        assert typed == [[r"msiexec /i C:\Temp\agent.msi /qn"]]
        assert shown == []
    finally:
        NotifyHooks.notify = None


def test_paste_types_the_clipboard_unless_use_box_is_checked():
    shown = []
    NotifyHooks.notify = lambda title, body: shown.append(body)
    try:
        service = KeeperService(_Config())
        handler = _Handler()
        handler.dialogs = mock.Mock()
        typed = []
        service._wait_clear = lambda h: None
        service._emit_steps = lambda h, steps: typed.append([step.text for step in steps]) or True
        service.ui_set_paste("from the box")
        with mock.patch("workshortcuts.keeperservice.time.sleep"):
            with mock.patch("workshortcuts.keeperservice.read_clipboard_text", return_value=""):
                service.fill_field(handler, "paste")
            assert typed == [] and "clipboard" in handler.dialogs.message.call_args[0][1]
            with mock.patch("workshortcuts.keeperservice.read_clipboard_text", return_value="x" * 4001):
                service.fill_field(handler, "paste")
            assert typed == [] and "longer than" in handler.dialogs.message.call_args[0][1]
            with mock.patch("workshortcuts.keeperservice.read_clipboard_text", return_value="from the clipboard"):
                service.fill_field(handler, "paste")
            assert typed == [["from the clipboard"]] and shown == []
            service.ui_set_paste_mode(True)
            service.fill_field(handler, "paste")
        assert typed[-1] == ["from the box"] and shown == []
    finally:
        NotifyHooks.notify = None


def test_search_does_not_start_a_refresh_when_the_catalog_is_already_loaded():
    from workshortcuts.keeperfill import SearchDoc

    service = KeeperService(_Config())
    service._search_docs = [SearchDoc("u", "Zoom", "zoom ada", "Contoso", "ada")]
    service._index = []
    service._index_at = 0.0  # old enough that a refresh would otherwise start
    service.refresh_index = mock.Mock(side_effect=AssertionError("search started a refresh"))
    hits = service._search("zoom")
    assert [hit.title for hit in hits] == ["Zoom"]
    service.refresh_index.assert_not_called()


def test_search_lists_shared_admin_usernames_first():
    from workshortcuts.keeperfill import SearchDoc

    service = KeeperService(_Config())
    service._search_docs = [
        SearchDoc("a", "Guest VPN", "vpn guest", "Contoso", "guest"),
        SearchDoc("b", "Admin VPN", "vpn admin", "Contoso", "rrcadmin"),
        SearchDoc("c", "Other VPN", "vpn other", "", "ada"),
        SearchDoc("d", "Break Glass", "vpn glass", "Contoso › Net", "svc-rradmin"),
    ]
    service._index = []
    hits = service._search("vpn")
    assert [(hit.title, hit.login) for hit in hits] == [
        ("Admin VPN", "rrcadmin"),
        ("Break Glass", "svc-rradmin"),
        ("Guest VPN", "guest"),
        ("Other VPN", "ada"),
    ]


def test_the_sync_notice_shows_while_the_live_vault_is_still_downloading():
    service = KeeperService(_Config())
    service._search_docs = [object()]  # last run's list is not the live vault
    service._refreshing = True
    assert service.ui_syncing() is True
    service._session_ready = True
    assert service.ui_syncing() is False


def test_an_idle_sync_waits_for_an_old_catalog_and_a_free_session():
    import time

    service = KeeperService(_Config())
    synced = []
    service._vault = lambda: mock.Mock(sync=lambda: synced.append("sync"))
    service.refresh_index = lambda: synced.append("refresh")
    service._sync_if_due()
    assert synced == []  # nothing has been catalogued yet
    service._index = []
    service._index_at = time.monotonic()
    service._sync_if_due()
    assert synced == []  # the catalog is still inside the quiet period
    service._index_at = 0.0
    service._worker.busy = lambda: True
    service._sync_if_due()
    assert synced == []  # someone is opening a record
    service._worker.busy = lambda: False
    service._sync_if_due()
    assert synced == ["sync", "refresh"]


def test_the_website_address_is_typed_without_a_notification():
    shown = []
    NotifyHooks.notify = lambda title, body: shown.append(body)
    try:
        service = KeeperService(_Config())
        handler = _Handler()
        handler.dialogs = mock.Mock()
        typed = []
        service._wait_clear = lambda h: None
        service._emit_steps = lambda h, steps: typed.append([step.text for step in steps]) or True
        service._active = VaultRecord("u", "Zoom", "ada", "pw", "https://zoom.example", "", {}, [])
        with mock.patch("workshortcuts.keeperservice.time.sleep"):
            service.fill_field(handler, "url")
        assert typed == [["zoom.example"]] and shown == []
        service._active = VaultRecord("u", "Zoom", "ada", "pw", "", "", {}, [])
        with mock.patch("workshortcuts.keeperservice.time.sleep"):
            service.fill_field(handler, "url")
        assert typed == [["zoom.example"]]
        assert "website address" in handler.dialogs.message.call_args[0][1]
    finally:
        NotifyHooks.notify = None


def test_copy_password_puts_it_on_the_clipboard_without_repeating_it():
    shown = []
    NotifyHooks.notify = lambda title, body: shown.append(body)
    try:
        service = KeeperService(_Config())
        service._active = VaultRecord("u", "Zoom", "ada", "pw", "", "", {}, [])
        armed = []
        service._arm_clipboard_clear = lambda value: armed.append(value)
        with mock.patch("workshortcuts.keeperservice.write_clipboard_text") as copy:
            service.copy_password(_Handler())
        copy.assert_called_once_with("pw")
        assert armed == ["pw"]
        assert shown == ["Password copied. Paste with Ctrl+V. It leaves the clipboard in 60 seconds."]
        assert "pw" not in shown[0]
        shown.clear()
        service._active = None
        service.copy_password(_Handler())
        assert shown == ["Open a record first."] and copy.call_count == 1
        service._active = VaultRecord("u", "Zoom", "ada", "", "", "", {}, [])
        service.copy_password(_Handler())
        assert "no password" in shown[-1] and copy.call_count == 1
    finally:
        NotifyHooks.notify = None


def test_a_later_copy_is_left_on_the_clipboard():
    service = KeeperService(_Config())
    with mock.patch("workshortcuts.keeperservice.read_clipboard_text", return_value="other"), \
            mock.patch("workshortcuts.keeperservice.clear_text") as clear:
        service._clear_clipboard("pw")
    clear.assert_not_called()
    with mock.patch("workshortcuts.keeperservice.read_clipboard_text", return_value="pw"), \
            mock.patch("workshortcuts.keeperservice.clear_text") as clear:
        service._clear_clipboard("pw")
    clear.assert_called_once_with()


def test_notifications_can_be_taken_over_by_another_platform():
    shown = []
    NotifyHooks.notify = lambda title, body: shown.append((title, body))
    NotifyHooks.notify_action = lambda title, body: True
    try:
        keeperservice._notify("Keeper", "Signed in.")
        assert keeperservice._notify_action("Keeper is logged out", "Click") is True
    finally:
        NotifyHooks.notify = None
        NotifyHooks.notify_action = None
    assert shown == [("Keeper", "Signed in.")]


class _Service:
    def __init__(self):
        self.logins = 0

    def ui_login(self):
        self.logins += 1


def _ui():
    service = _Service()
    ui = KeeperUI(service, object(), None, None)
    ui._send = mock.Mock()
    return ui, service


def test_a_clicked_tray_message_answers_the_notice_that_is_waiting():
    ui, _ = _ui()
    result = []
    waiter = threading.Thread(target=lambda: result.append(ui.notify("Keeper", "Click me", wait_s=3)))
    waiter.start()
    while not ui._send.called:
        pass
    token = ui._send.call_args.args[0]["token"]
    assert ui.handle({"op": "clicked", "token": token}) == {"ok": True}
    waiter.join(3)
    assert result == [True]


def test_an_old_notice_click_does_not_answer_a_newer_one():
    ui, _ = _ui()
    ui.notify("Keeper", "first")
    first = ui._send.call_args.args[0]["token"]
    assert ui.notify("Keeper", "second", wait_s=0.05) is False
    ui.handle({"op": "clicked", "token": first})
    assert ui.notify("Keeper", "third", wait_s=0.05) is False


def test_the_tray_menu_can_start_a_sign_in():
    ui, service = _ui()
    assert ui.handle({"op": "login"}) == {"ok": True}
    assert service.logins == 1
