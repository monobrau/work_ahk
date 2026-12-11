import os
import string
import types
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication

    from workshortcuts import keeperqt
except ImportError:  # the Qt window is optional; without PySide6 there is nothing to test
    keeperqt = None

UID = "Abcdefghijklmnopqr1234"
FOLDER = "ClientFolderUid00000001"
SECRET = "JBSWY3DPEHPK3PXP"
RECORD = {"uid": UID, "title": "Zoom", "login": "ada", "password": "pw", "notes": "n", "has_totp": True}


class _Bridge:
    def __init__(self):
        self.sent = []

    def request(self, op, callback=None, **args):
        self.sent.append((op, args, callback))

    def ops(self, *names):
        return [(op, args) for op, args, _cb in self.sent if op in names]

    def answer(self, op, reply):
        callback = next(cb for name, _args, cb in reversed(self.sent) if name == op)
        callback(reply)


class _MemorySettings:
    def __init__(self, *_args):
        pass

    def value(self, *_args):
        return None

    def setValue(self, *_args):
        pass


def _panel(record=RECORD):
    QApplication.instance() or QApplication([])
    bridge = _Bridge()
    with mock.patch.object(keeperqt, "QSettings", _MemorySettings):
        panel = keeperqt.PanelWindow(bridge)
    panel.set_record(record)
    return panel, bridge


def _editing(panel, bridge):
    panel.begin_edit()
    bridge.answer("edit", {"ok": True, "totp": SECRET})
    assert panel.editing


def _confirm(answer):
    return mock.patch.object(keeperqt.QMessageBox, "question", return_value=answer)


def test_closing_the_fill_window_hides_it_and_keeps_the_record():
    if keeperqt is None:
        return
    from PySide6.QtGui import QCloseEvent

    panel, _bridge = _panel()
    panel.show()
    event = QCloseEvent()
    panel.closeEvent(event)
    assert not event.isAccepted()
    assert not panel.isVisible()
    assert panel.has_record
    assert panel._password.text() == "pw"
    panel.present()
    assert panel.isVisible()


def test_copy_puts_the_field_on_the_clipboard_and_clears_only_that_text():
    if keeperqt is None:
        return
    from PySide6.QtWidgets import QPushButton

    panel, _bridge = _panel()
    copies = [button for button in panel.findChildren(QPushButton) if button.text() == "Copy"]
    assert len(copies) == 5  # login, password, token, website, paste box
    clipboard = mock.Mock()
    clipboard.text.return_value = "pw"
    with mock.patch.object(keeperqt.QGuiApplication, "clipboard", return_value=clipboard):
        panel._copy(panel._password)
        clipboard.setText.assert_called_once_with("pw")
        assert panel._clipboard_clear.isActive()
        panel._clear_copied()
        clipboard.clear.assert_called_once()
        clipboard.clear.reset_mock()
        panel._copied = "pw"
        clipboard.text.return_value = "something else"
        panel._clear_copied()
        clipboard.clear.assert_not_called()
        panel._login.clear()
        panel._copy(panel._login)
        clipboard.setText.assert_called_once_with("pw")
    panel._clipboard_clear.stop()
    panel.hide()


def test_edit_fetches_the_secret_then_makes_the_fields_editable():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel.begin_edit()
    assert bridge.ops("edit") == [("edit", {"uid": UID})] and not panel.editing
    bridge.answer("edit", {"ok": True, "totp": SECRET})
    assert panel.editing
    assert not panel._login.isReadOnly() and not panel._notes.isReadOnly()
    assert panel._token.text() == SECRET and panel._title_edit.text() == "Zoom"
    assert not panel._title_edit.isHidden() and not panel._edit_bar.isHidden()
    assert not panel._fill_buttons[0].isEnabled()
    panel.hide()


def test_only_changed_fields_are_sent_after_the_user_confirms():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    _editing(panel, bridge)
    panel._login.setText("bob")
    with _confirm(keeperqt.QMessageBox.Save):
        panel._save_edit()
    assert bridge.ops("save") == [("save", {"uid": UID, "changes": {"login": "bob"}})]
    bridge.answer("save", {"ok": True, "record": {**RECORD, "login": "bob"}})
    assert not panel.editing and panel._login.text() == "bob" and panel._login.isReadOnly()
    assert "Saved" in panel._countdown.text()
    panel.hide()


def test_nothing_is_sent_when_the_confirmation_is_declined_or_nothing_changed():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    _editing(panel, bridge)
    panel._save_edit()
    assert bridge.ops("save") == [] and "Nothing was changed" in panel._countdown.text()
    panel._password.setText("new")
    with _confirm(keeperqt.QMessageBox.Cancel):
        panel._save_edit()
    assert bridge.ops("save") == [] and panel.editing
    panel.hide()


def test_a_save_keeper_refuses_keeps_the_edit_open_with_the_reason():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    _editing(panel, bridge)
    panel._notes.setPlainText("changed")
    with _confirm(keeperqt.QMessageBox.Save):
        panel._save_edit()
    bridge.answer("save", {"ok": False, "error": "Keeper did not accept the change (No permission)."})
    assert panel.editing and panel._edit_bar.isEnabled()
    assert "No permission" in panel._countdown.text()
    panel.hide()


def test_cancel_discards_changes_after_confirming():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    _editing(panel, bridge)
    panel._login.setText("bob")
    with _confirm(keeperqt.QMessageBox.Cancel):
        panel._cancel_edit()
    assert panel.editing
    with _confirm(keeperqt.QMessageBox.Discard):
        panel._cancel_edit()
    assert not panel.editing and panel._login.text() == "ada"
    assert bridge.ops("save", "new") == []
    panel.hide()


def test_new_record_needs_a_title_and_a_client_folder():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel.begin_new()
    assert panel.editing and panel._title_edit.text() == "" and not panel._folder_row.isHidden()
    bridge.answer("folders", {"ok": True, "folders": [{"uid": FOLDER, "name": "Contoso"}]})
    assert panel._folder.currentData() == FOLDER
    panel._login.setText("ada")
    panel._save_edit()
    assert bridge.ops("new") == [] and "needs a title" in panel._countdown.text()
    panel._title_edit.setText("Fresh")
    with _confirm(keeperqt.QMessageBox.Save):
        panel._save_edit()
    assert bridge.ops("new") == [("new", {"changes": {"title": "Fresh", "login": "ada"}, "folder": FOLDER})]
    bridge.answer("new", {"ok": True, "record": {**RECORD, "title": "Fresh"}})
    assert not panel.editing and panel._title.text() == "Fresh" and panel._folder_row.isHidden()
    panel.hide()


def test_a_new_record_is_not_saved_until_a_client_folder_is_chosen():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel.begin_new()
    panel._title_edit.setText("Fresh")
    panel._save_edit()
    assert bridge.ops("new") == [] and "client folder" in panel._countdown.text()
    bridge.answer("folders", {"ok": True, "folders": [
        {"uid": FOLDER, "name": "Contoso"},
        {"uid": "OtherFolderUid000000002", "name": "Fabrikam"},
    ]})
    panel._save_edit()
    assert bridge.ops("new") == [] and "client folder" in panel._countdown.text()
    panel._folder.setCurrentIndex(1)
    with _confirm(keeperqt.QMessageBox.Save):
        panel._save_edit()
    assert bridge.ops("new") == [("new", {"changes": {"title": "Fresh"}, "folder": FOLDER})]
    panel.hide()


def test_cancelling_a_new_record_closes_the_panel_without_adding_anything():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel.begin_new()
    with _confirm(keeperqt.QMessageBox.Discard):
        panel._title_edit.setText("x")
        panel._cancel_edit()
    assert bridge.ops("active")  # ask the daemon before deciding what the panel shows
    bridge.answer("active", {"ok": True, "record": None})
    assert not panel.editing and not panel.has_record
    assert bridge.ops("new") == []


def test_cancelling_a_new_record_restores_the_daemon_active_credential():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel.begin_new()
    with _confirm(keeperqt.QMessageBox.Discard):
        panel._title_edit.setText("x")
        panel._cancel_edit()
    bridge.answer("active", {"ok": True, "record": {**RECORD, "title": "Kept"}})
    assert not panel.editing and panel.has_record
    assert panel._title.text() == "Kept" and panel._login.text() == "ada"
    assert not panel.isVisible()


def test_app_resyncs_active_record_from_the_daemon_without_showing_the_panel():
    if keeperqt is None:
        return
    QApplication.instance() or QApplication([])
    bridge = _Bridge()
    restored = []
    app = types.SimpleNamespace(
        panel=types.SimpleNamespace(
            set_record=lambda record: restored.append(record),
            has_record=False,
        ),
        bridge=bridge,
    )
    keeperqt.KeeperApp._request_active_sync(app)
    assert bridge.ops("active") == [("active", {})]
    keeperqt.KeeperApp._on_active_sync(app, {"ok": True, "record": RECORD})
    assert restored == [RECORD]
    assert not getattr(app.panel, "presented", False)


def test_unsaved_edits_do_not_survive_clearing_the_panel():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    _editing(panel, bridge)
    panel._password.setText("typed but not saved")
    panel.clear_record()
    assert not panel.editing and panel._password.text() == "" and not panel.has_record


def test_older_versions_cannot_be_edited():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel.set_record(RECORD, revision="set 2025-01-01")
    assert not panel._edit_button.isEnabled()
    panel.begin_edit()
    assert bridge.ops("edit") == [] and not panel.editing
    panel.set_record(RECORD)
    assert panel._edit_button.isEnabled()


def _password_colors(panel):
    QApplication.processEvents()
    image = panel._password.grab().toImage()
    colors = set()
    for x in range(image.width()):
        for y in range(image.height()):
            pixel = image.pixelColor(x, y)
            if pixel.red() > 150 and pixel.green() < 90 and pixel.blue() < 90:
                colors.add("red")
            elif pixel.blue() > 150 and pixel.red() < 90:
                colors.add("blue")
    return colors


def test_shown_password_colors_numbers_blue_and_symbols_red():
    if keeperqt is None:
        return
    for password, expected in (("abc", set()), ("123", {"blue"}), ("!#-", {"red"})):
        panel, _bridge = _panel({**RECORD, "password": password})
        panel.show()
        assert _password_colors(panel) == set()  # hidden: only dots
        panel._show_button.setChecked(True)
        assert _password_colors(panel) == expected, password
        panel.hide()


def test_generated_passwords_are_long_random_and_shown():
    if keeperqt is None:
        return
    panel, _bridge = _panel()
    panel._generate_password()
    first = panel._password.text()
    panel._generate_password()
    allowed = set(string.ascii_letters + string.digits + "!@#$%^&*-_")
    assert len(first) == 20 and set(first) <= allowed and first != panel._password.text()
    assert panel._show_button.isChecked()


class _Shown:
    def __init__(self, shown):
        self.shown = shown

    def isVisible(self):
        return self.shown

    def hide(self):
        self.shown = False


def _app(panel_shown, search_shown):
    shown = []
    return types.SimpleNamespace(
        panel=_Shown(panel_shown),
        search=_Shown(search_shown),
        show_panel=lambda: shown.append("panel"),
    ), shown


def test_toggle_hides_the_fill_panel_and_leaves_search_alone():
    if keeperqt is None:
        return
    app, shown = _app(True, True)
    keeperqt.KeeperApp.toggle_panel(app)
    assert not app.panel.shown and app.search.shown and shown == []


def test_toggle_brings_the_fill_panel_back_when_it_is_hidden():
    if keeperqt is None:
        return
    app, shown = _app(False, False)
    keeperqt.KeeperApp.toggle_panel(app)
    assert shown == ["panel"]


def test_k_hides_search_when_it_is_already_open():
    if keeperqt is None:
        return
    app, shown = _app(False, True)
    keeperqt.KeeperApp.toggle_search(app)
    assert not app.search.shown and shown == []


def test_k_brings_search_back_and_leaves_the_fill_panel_open():
    if keeperqt is None:
        return
    app, shown = _app(True, False)
    app.search.present = lambda: shown.append("present")
    app.show_search = lambda: keeperqt.KeeperApp.show_search(app)
    keeperqt.KeeperApp.toggle_search(app)
    assert app.panel.shown and shown == ["present"]


def test_search_opens_without_closing_the_fill_panel():
    if keeperqt is None:
        return
    app, shown = _app(True, False)
    app.search.present = lambda: shown.append("present")
    keeperqt.KeeperApp.show_search(app)
    assert app.panel.shown and shown == ["present"]


def test_the_character_delay_slider_and_number_stay_together_and_save():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel.show()
    assert bridge.ops("key_delay") == [("key_delay", {})]
    bridge.answer("key_delay", {"ok": True, "ms": 60})
    assert (panel._delay_slider.value(), panel._delay_box.value()) == (60, 60)
    panel._delay_box.setValue(40)
    panel._delay_box.editingFinished.emit()
    assert bridge.ops("key_delay")[-1] == ("key_delay", {"ms": 40})
    panel._delay_slider.setValue(15)
    panel._delay_slider.sliderReleased.emit()
    assert panel._delay_box.value() == 15
    assert bridge.ops("key_delay")[-1] == ("key_delay", {"ms": 15})
    panel.hide()


def test_the_paste_box_stays_across_records_and_fills_with_its_own_button():
    if keeperqt is None:
        return
    panel, bridge = _panel()
    panel._paste.setText("net use Z: \\\\files\\share")
    assert bridge.ops("paste_text")[-1] == ("paste_text", {"text": "net use Z: \\\\files\\share"})
    panel.clear_record()
    panel.set_record({**RECORD, "uid": "Zyxwvutsrqponmlkji9876", "title": "Other"})
    assert panel._paste.text() == "net use Z: \\\\files\\share"
    panel._fill("paste")
    assert bridge.ops("fill")[-1] == ("fill", {"which": "paste"})
    assert f"{keeperqt.PASTE_KEY} paste" in keeperqt.HOTKEY_HINT and "D Ctrl+Alt+Del" in keeperqt.HOTKEY_HINT
    panel.set_record({**RECORD, "url": "https://zoom.example"})
    assert panel._url.text() == "https://zoom.example"
    panel._fill("url")
    assert bridge.ops("fill")[-1] == ("fill", {"which": "url"})


def test_the_search_window_shares_the_paste_box_and_fills_it():
    if keeperqt is None:
        return
    app = QApplication.instance() or QApplication([])
    bridge_class = type("_AppBridge", (_Bridge,), {"closed": mock.Mock(), "on_command": None})
    with mock.patch.object(keeperqt, "Bridge", bridge_class), mock.patch.object(keeperqt, "QSettings", _MemorySettings):
        keeper = keeperqt.KeeperApp(app)
    bridge = keeper.bridge
    keeper.search.paste.textEdited.emit("ipconfig /all")  # as if typed
    assert keeper.panel._paste.text() == "ipconfig /all"
    assert bridge.ops("paste_text") == [("paste_text", {"text": "ipconfig /all"})]
    keeper.panel._paste.textEdited.emit("whoami")
    assert keeper.search.paste.text() == "whoami"
    keeper.search._input.setText("contoso firewall")
    keeper.search.present()  # the query stays; the paste box does too
    assert keeper.search._input.text() == "contoso firewall"
    assert keeper.search._input.selectedText() == "contoso firewall"
    assert keeper.search.paste.text() == "whoami"
    keeper.search._fill_paste()
    assert bridge.ops("fill")[-1] == ("fill", {"which": "paste"})
    assert not keeper.search.paste_use.isChecked() and not keeper.panel._paste_use.isChecked()  # clipboard by default
    keeper.search.paste_use.click()
    assert keeper.panel._paste_use.isChecked()
    assert bridge.ops("paste_mode") == [("paste_mode", {"use_box": True})]
    keeper.panel._paste_use.click()
    assert not keeper.search.paste_use.isChecked()
    assert bridge.ops("paste_mode")[-1] == ("paste_mode", {"use_box": False})
    keeper.search.hide()


def test_a_panel_saved_off_the_current_screens_is_brought_back():
    if keeperqt is None:
        return
    panel, _bridge = _panel()
    panel.hide()
    written = []

    class _Offscreen:
        def value(self, key):
            return keeperqt.QPoint(4183, 1036) if key == "panel/pos" else None

        def setValue(self, key, value):
            written.append((key, value))

    panel._settings = _Offscreen()
    screen = mock.Mock()
    screen.availableGeometry.return_value = keeperqt.QRect(0, 0, 1536, 960)
    with (
        mock.patch.object(keeperqt.QGuiApplication, "screens", return_value=[screen]),
        mock.patch.object(keeperqt, "_center_on_pointer_screen") as center,
    ):
        panel.present()
    center.assert_called_once_with(panel)
    assert written and written[0][0] == "panel/pos"
    panel.hide()


def test_a_panel_position_on_a_connected_screen_is_kept():
    if keeperqt is None:
        return
    panel, _bridge = _panel()
    panel.hide()

    class _Onscreen:
        def value(self, _key):
            return keeperqt.QPoint(100, 80)

        def setValue(self, *_args):
            raise AssertionError("a position that is on a screen should be left alone")

    panel._settings = _Onscreen()
    screen = mock.Mock()
    screen.availableGeometry.return_value = keeperqt.QRect(0, 0, 1536, 960)
    with (
        mock.patch.object(keeperqt.QGuiApplication, "screens", return_value=[screen]),
        mock.patch.object(keeperqt, "_center_on_pointer_screen") as center,
    ):
        panel.present()
    center.assert_not_called()
    assert panel.pos() == keeperqt.QPoint(100, 80)
    panel.hide()


def test_the_search_box_is_asked_for_focus_until_it_has_it():
    if keeperqt is None:
        return
    QApplication.instance() or QApplication([])
    search = keeperqt.SearchWindow(_Bridge(), lambda _record: None)
    search.isVisible = lambda: True
    search.isActiveWindow = lambda: False
    search.raise_ = mock.Mock()
    search.activateWindow = mock.Mock()
    search._input.setFocus = mock.Mock()
    search.winId = lambda: 42
    with (
        mock.patch.object(keeperqt, "_win_set_foreground") as foreground,
        mock.patch.object(keeperqt.QTimer, "singleShot") as later,
        mock.patch.object(keeperqt.QApplication, "focusWidget", return_value=None),
    ):
        search._grab_focus_windows(0)
    foreground.assert_called_once_with(42)
    search._input.setFocus.assert_called_once()
    later.assert_called_once()
    search.isActiveWindow = lambda: True
    search._input.hasFocus = lambda: True
    with mock.patch.object(keeperqt, "_win_set_foreground") as foreground:
        search._grab_focus_windows(1)  # it already has the keyboard, so it stops asking
    foreground.assert_not_called()
    search.deleteLater()


def test_a_desktop_that_prefers_dark_is_not_left_on_the_light_palette():
    if keeperqt is None:
        return
    hints = mock.Mock()
    hints.colorScheme.return_value = keeperqt.Qt.ColorScheme.Light
    with (
        mock.patch.object(keeperqt.QGuiApplication, "styleHints", return_value=hints),
        mock.patch.object(keeperqt.subprocess, "run", return_value=mock.Mock(stdout="'prefer-dark'\n")) as run,
    ):
        assert keeperqt._desktop_prefers_dark() is True
    run.assert_called_once()
    hints.colorScheme.return_value = keeperqt.Qt.ColorScheme.Dark
    with mock.patch.object(keeperqt.QGuiApplication, "styleHints", return_value=hints), mock.patch.object(
        keeperqt.subprocess, "run"
    ) as run:
        assert keeperqt._desktop_prefers_dark() is True
    run.assert_not_called()
    hints.colorScheme.return_value = keeperqt.Qt.ColorScheme.Light
    with (
        mock.patch.object(keeperqt.QGuiApplication, "styleHints", return_value=hints),
        mock.patch.object(keeperqt.subprocess, "run", return_value=mock.Mock(stdout="'default'\n")),
    ):
        assert keeperqt._desktop_prefers_dark() is False


def test_fedora_kde_dark_scheme_is_recognized_when_qt_stays_light():
    if keeperqt is None:
        return
    assert keeperqt._kde_text_prefers_dark("[General]\nColorScheme=BreezeDark\n")
    assert keeperqt._kde_text_prefers_dark("LookAndFeelPackage=org.kde.breezedark.desktop\n")
    assert not keeperqt._kde_text_prefers_dark("[General]\nColorScheme=Breeze\n")
    hints = mock.Mock()
    hints.colorScheme.return_value = keeperqt.Qt.ColorScheme.Light
    with (
        mock.patch.object(keeperqt.QGuiApplication, "styleHints", return_value=hints),
        mock.patch.object(keeperqt, "_gsettings_prefers_dark", return_value=False),
        mock.patch.object(keeperqt, "_kde_prefers_dark", return_value=True),
    ):
        assert keeperqt._desktop_prefers_dark() is True


def test_a_narrow_result_row_keeps_the_login_and_shortens_the_title():
    if keeperqt is None:
        return
    from PySide6.QtGui import QFontMetrics

    app = QApplication.instance() or QApplication([])
    metrics = QFontMetrics(app.font())
    login = "ada@example.com"
    full = metrics.horizontalAdvance(f"Acme  ›  A very long record title  —  {login}")
    pieces = keeperqt._fit_hit_line(metrics, full - 30, "Acme", "A very long record title", login)
    text = "".join(part for part, _role in pieces)
    assert login in text
    assert "…" in text
    roles = [role for _part, role in pieces]
    assert roles[-1] == "login"


def test_hyprland_centering_uses_the_monitor_under_the_cursor():
    if keeperqt is None:
        return
    import json

    title = "Keeper Fill — search"
    monitors = [
        {"name": "DP-2", "x": 0, "y": 0, "width": 2560, "height": 1440},
        {"name": "DP-3", "x": 2560, "y": 0, "width": 2560, "height": 1440},
    ]
    clients = [{"title": title, "size": [608, 420], "at": [5000, 510]}]
    sent = []

    def fake(text):
        sent.append(text)
        if text == "j/clients":
            return json.dumps(clients)
        if text == "j/monitors":
            return json.dumps(monitors)
        if text == "cursorpos":
            return "3000, 100"  # the right monitor
        return "ok"

    with mock.patch("workshortcuts.hyprwatch._command", fake):
        assert keeperqt._place_on_hyprland_monitor(title) is True
    assert "x = 3536" in sent[-1] and "y = 510" in sent[-1]
    with mock.patch("workshortcuts.hyprwatch._command", lambda text: "[]" if text == "j/clients" else "ok"):
        assert keeperqt._place_on_hyprland_monitor(title) is False


def test_the_tray_restart_restarts_keeper_fill_outside_the_service():
    if keeperqt is None:
        return
    app = mock.Mock()
    with mock.patch.object(keeperqt.shutil, "which", return_value="/usr/bin/systemd-run"):
        with mock.patch.object(keeperqt.subprocess, "Popen") as popen:
            keeperqt.KeeperApp.restart_service(app)
    assert popen.call_args.args[0] == [
        "systemd-run", "--user", "--scope", "--collect", "--",
        "systemctl", "--user", "restart", "keeper-fill.service",
    ]
    units = ["workshortcuts.service", "workshortcuts-gui.service"]
    with mock.patch.object(keeperqt.shutil, "which", return_value=None):
        assert keeperqt.user_service_command("restart", units) == [
            "systemctl", "--user", "--no-block", "restart", *units,
        ]
    with mock.patch.object(keeperqt.sys, "platform", "win32"):
        assert keeperqt._service_is_installed() is False
