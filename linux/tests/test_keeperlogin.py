import json
import os
import stat
import sys
import tempfile
import threading
from unittest import mock

from keepersdk.authentication.login_auth import (
    LoginStepConnected,
    LoginStepDeviceApproval,
    LoginStepError,
    LoginStepPassword,
    LoginStepSsoDataKey,
    LoginStepSsoToken,
    LoginStepTwoFactor,
    TwoFactorChannel,
    TwoFactorDuration,
    TwoFactorPushAction,
)

from workshortcuts import keeperservice
from workshortcuts.keeper_login import (
    SignIn,
    fix_push_shutdown,
    looks_like_sso_token,
    prepare_sdk_config,
    save_session,
    stop_push_loop,
)
from workshortcuts.keeperservice import KeeperService
from workshortcuts.keeperworker import KeeperWorker
from workshortcuts.keepervault import KeeperError, KeeperLoginRequired

TOKEN = "AbCdEfGh0123456789_-" * 4  # 80 base64url characters
URL = "https://keepersecurity.com/api/rest/sso/saml/login/1?payload=x"


def _fake(base, **attrs):
    """A step of a real SDK type without having to implement all of its methods."""
    cls = type("Fake" + base.__name__, (base,), attrs)
    cls.__abstractmethods__ = frozenset()
    return cls


_Connected = _fake(LoginStepConnected, take_keeper_auth=lambda self: None)
_Approval = _fake(LoginStepDeviceApproval)
_DataKey = _fake(LoginStepSsoDataKey)
_Password = _fake(LoginStepPassword)


class _Login:
    def __init__(self, step=None):
        self.login_step = step


class _Sso(_fake(LoginStepSsoToken, sso_login_url=URL)):
    def __init__(self, login, then, reject_first=0):
        self.login = login
        self.then = then
        self.reject = reject_first
        self.tokens = []

    def set_sso_token(self, token):
        self.tokens.append(token)
        if len(self.tokens) <= self.reject:
            raise RuntimeError("bad token")
        self.login.login_step = self.then


class _Channel:
    def __init__(self, channel_type, uid, name=""):
        self.channel_type = channel_type
        self.channel_uid = uid
        self.channel_name = name


class _TwoFactor(_fake(LoginStepTwoFactor)):
    def __init__(self, login, channels, then, wrong_codes=0, approves_push=True):
        self.login = login
        self._channels = channels
        self.then = then
        self._wrong = wrong_codes
        self._approves = approves_push
        self.sent = []
        self.pushes = []
        self.push_error = None

    def get_channels(self):
        return self._channels

    def send_push(self, uid, action):
        if self.push_error:
            raise self.push_error
        self.pushes.append((uid, action))
        if self._approves:  # Keeper tells the sign-in over the websocket
            self.login.login_step = self.then

    def send_code(self, uid, code):
        self.sent.append((uid, code))
        if len(self.sent) <= self._wrong:
            raise RuntimeError("invalid code")
        self.login.login_step = self.then


class _Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


def _flow(login, clipboard=("",), codes=(), timeout_s=10, push_wait_s=10):
    reads = list(clipboard)
    asked = list(codes)
    opened = []
    notices = []
    clock = _Clock()

    def read():
        return reads.pop(0) if len(reads) > 1 else reads[0]

    flow = SignIn(
        login, opened.append, read, lambda: asked.pop(0) if asked else "",
        lambda title, body: notices.append(title),
        timeout_s=timeout_s, push_wait_s=push_wait_s, poll_s=1, sleep=clock.sleep, now=clock.now,
    )
    flow.opened = opened
    flow.notices = notices
    flow.clock = clock
    return flow


def test_token_shape():
    assert looks_like_sso_token(TOKEN)
    assert looks_like_sso_token(f"  {TOKEN}\n")
    assert not looks_like_sso_token("hunter2")
    assert not looks_like_sso_token("a long sentence with spaces " * 5)
    assert not looks_like_sso_token("")


def test_opens_the_link_then_hands_over_the_token_once_it_is_copied():
    login = _Login()
    step = login.login_step = _Sso(login, _Connected())
    flow = _flow(login, clipboard=["old text", "old text", TOKEN])
    assert flow.run() is True
    assert flow.opened == [URL]
    assert step.tokens == [TOKEN] and flow.blocked is None


def test_token_already_on_the_clipboard_is_tried_first():
    login = _Login()
    step = login.login_step = _Sso(login, _Connected())
    flow = _flow(login, clipboard=[TOKEN], timeout_s=3)
    assert flow.run() is True
    assert step.tokens == [TOKEN]


def test_other_clipboard_text_is_ignored_until_a_token_appears():
    login = _Login()
    step = login.login_step = _Sso(login, _Connected())
    flow = _flow(login, clipboard=["", "my-password-123", "another thing", TOKEN])
    assert flow.run() is True
    assert step.tokens == [TOKEN]


def test_token_keeper_rejects_is_not_retried_until_the_clipboard_changes():
    login = _Login()
    step = login.login_step = _Sso(login, _Connected(), reject_first=1)
    other = "ZyXwVu9876543210-_" * 4
    flow = _flow(login, clipboard=["", TOKEN, TOKEN, TOKEN, other])
    assert flow.run() is True
    assert step.tokens == [TOKEN, other]


def test_master_password_stops_the_sign_in_and_says_what_is_needed():
    flow = _flow(_Login(_Password()))
    assert flow.run() is False
    assert "master password" in flow.blocked and "keeper login" in flow.blocked


class _DeviceApproval(_Approval):
    """Like the SDK: every resume() is a new login, so a new step object until approved."""

    def __init__(self, login, then, approved_at, log):
        self.login, self.then, self.approved_at, self.log = login, then, approved_at, log

    def send_push(self, channel):
        self.log.append(("push", channel.name))

    def resume(self):
        self.log.append(("resume", self.login.clock.t))
        approved = self.approved_at is not None and self.login.clock.t >= self.approved_at
        self.login.login_step = self.then if approved else _DeviceApproval(self.login, self.then, self.approved_at, self.log)


def _approval_flow(approved_at, timeout_s=400, push_wait_s=180):
    login = _Login()
    log = []
    login.login_step = _DeviceApproval(login, _Connected(), approved_at, log)
    flow = _flow(login, timeout_s=timeout_s, push_wait_s=push_wait_s)
    login.clock = flow.clock
    return flow, log


def test_device_approval_pushes_once_and_checks_back_until_approved():
    flow, log = _approval_flow(approved_at=40)
    assert flow.run() is True
    assert [e for e in log if e[0] == "push"] == [("push", "KeeperPush")]
    assert len([e for e in log if e[0] == "resume"]) == 3  # at 15, 30 and 45 seconds
    assert flow.notices == ["Keeper sign-in"]


def test_device_approval_sends_the_email_link_once_after_a_minute():
    flow, log = _approval_flow(approved_at=100)
    assert flow.run() is True
    assert [e for e in log if e[0] == "push"] == [("push", "KeeperPush"), ("push", "Email")]


def test_device_approval_that_never_comes_times_out_with_what_to_do():
    flow, log = _approval_flow(approved_at=None, push_wait_s=120)
    assert flow.run() is False
    assert "device approval" in flow.blocked
    assert len([e for e in log if e[0] == "push"]) == 2  # one push, one email, no repeats


def test_keeper_errors_are_reported():
    flow = _flow(_Login(LoginStepError("throttled", "Try again in 2 minute")))
    assert flow.run() is False
    assert "throttled" in flow.blocked and "2 minute" in flow.blocked


def _two_factor(channels, **kwargs):
    login = _Login()
    step = login.login_step = _TwoFactor(login, channels, _Connected(), **kwargs)
    return login, step


def test_two_factor_code_goes_to_the_authenticator_channel():
    login, step = _two_factor([_Channel(TwoFactorChannel.Backup, b"b"), _Channel(TwoFactorChannel.Authenticator, b"a")])
    flow = _flow(login, codes=["123 456"])
    assert flow.run() is True
    assert step.sent == [(b"a", "123456")] and flow.blocked is None


def test_wrong_code_is_asked_for_again_and_then_gives_up():
    login, step = _two_factor([_Channel(TwoFactorChannel.Authenticator, b"a")], wrong_codes=99)
    flow = _flow(login, codes=["111111", "222222", "333333", "444444"])
    assert flow.run() is False
    assert len(step.sent) == 3
    assert "did not accept" in flow.blocked
    assert "RuntimeError" in flow.blocked and "invalid code" in flow.blocked
    assert not any(code in flow.blocked for code in ("111111", "222222", "333333"))


def test_closing_the_code_dialog_cancels_the_sign_in():
    login, step = _two_factor([_Channel(TwoFactorChannel.Authenticator, b"a")])
    flow = _flow(login, codes=[""])
    assert flow.run() is False
    assert step.sent == [] and "No two-factor code" in flow.blocked


def test_sms_or_security_key_only_stops_with_a_message():
    login, step = _two_factor([_Channel(TwoFactorChannel.TextMessage, b"s"), _Channel(TwoFactorChannel.SecurityKey, b"k")])
    flow = _flow(login, codes=["123456"])
    assert flow.run() is False
    assert step.sent == [] and "keeper login" in flow.blocked


def test_duo_passcode_from_the_phone_is_submitted_off_the_websocket_thread():
    """The SDK's own handler runs on the socket thread and its errors are discarded there."""
    from keepersdk.authentication.notifications import FanOut

    login, step = _two_factor([_Channel(TwoFactorChannel.DuoSecurity, b"d")], approves_push=False)
    pushes = login.push_notifications = FanOut()
    on_socket = []
    in_socket = [False]

    def push_handler(event):
        if in_socket[0]:
            on_socket.append(True)
            raise RuntimeError("must not run on the socket")
        step.send_code(b"d", str(event["passcode"]))

    step.push_handler = push_handler
    pushes.register_callback(push_handler)

    def send_push(uid, action):
        step.pushes.append((uid, action))

    step.send_push = send_push

    def send_code(uid, code):
        step.sent.append((uid, code))
        step.login.login_step = step.then

    step.send_code = send_code
    flow = _flow(login, timeout_s=30, push_wait_s=20)

    def sleep(seconds):
        flow.clock.t += seconds
        if flow.clock.t >= 2 and not step.sent:
            in_socket[0] = True
            try:
                pushes.push({"event": "received_totp", "passcode": "999111"})
            finally:
                in_socket[0] = False

    flow._sleep = sleep
    assert flow.run() is True
    assert on_socket == []
    assert step.sent == [(b"d", "999111")]


def test_duo_push_that_includes_a_login_token_still_submits_the_passcode():
    """Keeper sends the code and a token together. Resuming with only the token never finishes two-factor."""
    from keepersdk import utils
    from keepersdk.authentication.notifications import FanOut

    login, step = _two_factor([_Channel(TwoFactorChannel.DuoSecurity, b"d")], approves_push=False)
    step._login_token = b"old-token"
    step.resumed = False
    pushes = login.push_notifications = FanOut()

    def sdk_handler(event):
        if "encryptedLoginToken" in event:
            step.resumed = True
            return False
        step.send_code(b"d", str(event["passcode"]))

    step.push_handler = sdk_handler
    pushes.register_callback(sdk_handler)

    def send_push(uid, action):
        step.pushes.append((uid, action))

    step.send_push = send_push
    flow = _flow(login, timeout_s=30, push_wait_s=20)

    def sleep(seconds):
        flow.clock.t += seconds
        if flow.clock.t >= 2 and not step.sent:
            pushes.push({
                "event": "received_totp",
                "passcode": "999111",
                "encryptedLoginToken": utils.base64_url_encode(b"fresh-token"),
            })

    flow._sleep = sleep
    assert flow.run() is True
    assert step.sent == [(b"d", "999111")]
    assert step._login_token == b"fresh-token"
    assert step.resumed is False


def test_duo_push_is_sent_and_the_approval_completes_the_sign_in_without_typing():
    login, step = _two_factor([_Channel(TwoFactorChannel.Authenticator, b"t"), _Channel(TwoFactorChannel.DuoSecurity, b"d")])
    flow = _flow(login, codes=["123456"])
    assert flow.run() is True
    assert step.pushes == [(b"d", TwoFactorPushAction.DuoPush)]
    assert step.sent == [] and flow.notices  # nothing asked of Keeper, the user was told to approve


def test_keeper_push_is_preferred_over_duo():
    login, step = _two_factor([_Channel(TwoFactorChannel.DuoSecurity, b"d"), _Channel(TwoFactorChannel.KeeperDNA, b"k")])
    assert _flow(login).run() is True
    assert step.pushes == [(b"k", TwoFactorPushAction.KeeperDna)]


def test_a_typed_code_finishes_the_sign_in_when_the_push_never_comes_back():
    login, step = _two_factor([_Channel(TwoFactorChannel.DuoSecurity, b"d")], approves_push=False)
    flow = _flow(login, codes=["654 321"], timeout_s=100, push_wait_s=80)
    assert flow.run() is True
    assert step.sent == [(b"d", "654321")]
    assert flow.clock.t >= 45


def test_push_that_is_never_approved_times_out_after_one_push():
    login, step = _two_factor([_Channel(TwoFactorChannel.DuoSecurity, b"d")], approves_push=False)
    flow = _flow(login, timeout_s=100, push_wait_s=20)
    assert flow.run() is False
    assert len(step.pushes) == 1 and step.sent == []  # no second push, nothing for Keeper to throttle
    assert "push approval" in flow.blocked


def test_approval_is_remembered_for_up_to_30_days_within_what_the_method_allows():
    duo = _Channel(TwoFactorChannel.DuoSecurity, b"d")
    login, step = _two_factor([duo])
    duo.max_expiration = TwoFactorDuration.Forever
    assert _flow(login).run() is True
    assert step.duration == TwoFactorDuration.Every30Days
    duo.max_expiration = TwoFactorDuration.EveryDay
    login, step = _two_factor([duo])
    assert _flow(login).run() is True
    assert step.duration == TwoFactorDuration.EveryDay
    login, step = _two_factor([_Channel(TwoFactorChannel.DuoSecurity, b"d")])  # limit unknown: stay per-login
    assert _flow(login).run() is True
    assert step.duration == TwoFactorDuration.EveryLogin


def test_failed_push_falls_back_to_an_authenticator_code():
    login, step = _two_factor([_Channel(TwoFactorChannel.DuoSecurity, b"d"), _Channel(TwoFactorChannel.Authenticator, b"t")])
    step.push_error = RuntimeError("push unavailable")
    flow = _flow(login, codes=["654 321"])
    assert flow.run() is True
    assert step.pushes == [] and step.sent == [(b"t", "654321")]


def test_failed_push_with_no_code_entered_stops_with_a_message():
    login, step = _two_factor([_Channel(TwoFactorChannel.KeeperDNA, b"k")])
    step.push_error = RuntimeError("push unavailable")
    flow = _flow(login)
    assert flow.run() is False
    assert step.sent == [] and "No two-factor code" in flow.blocked


def test_push_shutdown_does_not_wait_on_the_thread_that_runs_it():
    import asyncio

    from keepersdk import background
    from keepersdk.authentication import notifications

    class _Pushes(notifications.BasePushNotifications):
        def on_messaged_received(self, message):
            pass

        async def on_connected(self):
            pass

        def get_connection_parameters(self):
            return None

    fix_push_shutdown()
    background.init()
    pushes = _Pushes()
    done = threading.Event()

    async def finish_the_sign_in_from_the_websocket_thread():
        pushes.shutdown()  # the SDK used to wait here for work only this thread can do
        done.set()

    asyncio.run_coroutine_threadsafe(finish_the_sign_in_from_the_websocket_thread(), background.get_loop())
    assert done.wait(3)
    assert pushes.is_completed


def test_the_push_loop_is_closed_before_the_process_exits():
    import asyncio
    import contextlib
    import gc
    import io

    from keepersdk import background

    background.init()
    started = threading.Event()

    async def stay_open():
        started.set()
        await asyncio.Event().wait()

    asyncio.run_coroutine_threadsafe(stay_open(), background.get_loop())
    assert started.wait(3)
    log = io.StringIO()
    with contextlib.redirect_stderr(log):
        stop_push_loop()
        gc.collect()
    text = log.getvalue()
    assert "Task was destroyed" not in text
    assert "Event loop is closed" not in text
    assert background._loop is None


def test_save_session_replaces_only_the_session_values_in_commanders_config():
    with tempfile.TemporaryDirectory() as folder:
        sdk = os.path.join(folder, "sdk.json")
        commander = os.path.join(folder, "commander.json")
        with open(sdk, "w") as fp:
            json.dump({
                "last_login": "me@example.com", "last_server": "keepersecurity.com",
                "users": [{"user": "me@example.com", "server": "keepersecurity.com", "last_device": {"device_token": "DEV"}}],
                "servers": [{"server": "keepersecurity.com", "server_key_id": 7}],
                "devices": [{"device_token": "DEV", "private_key": "KEY",
                             "server_info": [{"server": "keepersecurity.com", "clone_code": "NEWCLONE"}]}],
            }, fp)
        with open(commander, "w") as fp:
            json.dump({"server": "keepersecurity.com", "user": "me@example.com", "device_token": "DEV",
                       "private_key": "KEY", "clone_code": "OLDCLONE", "keep_me": 1}, fp)
        assert save_session(sdk, commander) is True
        saved = json.load(open(commander))
        assert saved["clone_code"] == "NEWCLONE" and saved["keep_me"] == 1
        assert saved["device_token"] == "DEV" and saved["user"] == "me@example.com"
        assert stat.S_IMODE(os.stat(commander).st_mode) == 0o600


def _saved_storage(commander_major):
    with tempfile.TemporaryDirectory() as folder:
        sdk = os.path.join(folder, "sdk.json")
        commander = os.path.join(folder, "commander.json")
        with open(sdk, "w") as fp:
            json.dump({
                "last_login": "me@example.com", "last_server": "keepersecurity.com",
                "users": [{"user": "me@example.com", "server": "keepersecurity.com", "last_device": {"device_token": "DEV"}}],
                "devices": [{"device_token": "DEV", "private_key": "KEY",
                             "server_info": [{"server": "keepersecurity.com", "clone_code": "NEWCLONE"}]}],
            }, fp)
        with open(commander, "w") as fp:
            json.dump({"config_storage": "os-keychain://abc"}, fp)
        with mock.patch("workshortcuts.keeper_login._commander_major", return_value=commander_major):
            assert save_session(sdk, commander) is True
        return json.load(open(commander)).get("config_storage")


def test_commander_17_is_not_given_a_config_storage_it_refuses():
    assert _saved_storage(17) is None


def test_commander_18_is_told_to_use_the_config_file():
    assert _saved_storage(18) == "file"


def test_sdk_config_starts_from_commanders_file_session_and_is_kept_after_that():
    with tempfile.TemporaryDirectory() as folder:
        commander = os.path.join(folder, "config.json")
        with open(commander, "w") as fp:
            json.dump({"user": "me@example.com", "device_token": "DEV", "config_storage": "file"}, fp)
        sdk = prepare_sdk_config(commander)
        assert json.load(open(sdk))["device_token"] == "DEV"
        with open(sdk, "w") as fp:
            json.dump({"devices": ["registered on this PC"]}, fp)
        assert prepare_sdk_config(commander) == sdk
        assert json.load(open(sdk)) == {"devices": ["registered on this PC"]}


def test_sdk_config_starts_empty_when_commander_keeps_the_device_in_the_keychain():
    with tempfile.TemporaryDirectory() as folder:
        commander = os.path.join(folder, "config.json")
        with open(commander, "w") as fp:
            json.dump({"config_storage": "os-keychain://abc"}, fp)
        assert json.load(open(prepare_sdk_config(commander))) == {}


def test_save_session_leaves_the_config_alone_when_there_is_no_session():
    with tempfile.TemporaryDirectory() as folder:
        sdk = os.path.join(folder, "sdk.json")
        commander = os.path.join(folder, "commander.json")
        with open(sdk, "w") as fp:
            json.dump({}, fp)
        with open(commander, "w") as fp:
            json.dump({"clone_code": "OLDCLONE"}, fp)
        assert save_session(sdk, commander) is False
        assert json.load(open(commander)) == {"clone_code": "OLDCLONE"}


_LOGGED_OUT = r"""
import json
print(json.dumps({"ready": False, "login_required": True,
                  "error": "Keeper is not logged in. Run `keeper login` in a terminal, then try again."}), flush=True)
"""

_OTHER_FAILURE = r"""
import json
print(json.dumps({"ready": False, "error": "Keeper sync failed (OSError)."}), flush=True)
"""


def test_worker_reports_logged_out_to_the_daemon():
    seen = []
    worker = KeeperWorker([sys.executable, "-c", _LOGGED_OUT])
    worker.on_login_required = lambda: seen.append(1)
    try:
        worker.request("get", uid="Abcdefghijklmnopqr1234")
        assert False, "expected KeeperLoginRequired"
    except KeeperLoginRequired:
        pass
    finally:
        worker.stop()
    assert seen == [1]


def test_other_startup_failures_do_not_raise_the_login_alert():
    seen = []
    worker = KeeperWorker([sys.executable, "-c", _OTHER_FAILURE])
    worker.on_login_required = lambda: seen.append(1)
    try:
        worker.request("get", uid="Abcdefghijklmnopqr1234")
        assert False, "expected KeeperError"
    except KeeperLoginRequired:
        assert False, "should not be a login error"
    except KeeperError:
        pass
    finally:
        worker.stop()
    assert seen == []


class _Config:
    def get(self, section, key, default=""):
        return {"personal_riverrun": "me@example.com"}.get(key, default) if section == "Emails" else default

    def get_int(self, section, key, default=0):
        return default

    def reload(self):
        pass


def _service_with_alert(clicked, login_result=(True, "")):
    """A service whose alert and login are fakes; runs the offer inline. It starts with no saved search copy."""
    with mock.patch.object(keeperservice, "load_search_docs", return_value=None):
        service = KeeperService(_Config())
    calls = {"alerts": 0, "logins": []}

    def alert(_title, _body):
        calls["alerts"] += 1
        return clicked

    def login(user, on_notice=None):
        calls["logins"].append(user)
        return login_result

    patches = [
        mock.patch.object(keeperservice, "_notify_action", alert),
        mock.patch.object(keeperservice, "run_login", login),
        mock.patch.object(keeperservice, "_notify", lambda *_: None),
        mock.patch.object(service, "refresh_index", lambda: calls.setdefault("refreshed", True)),
        mock.patch.object(threading.Thread, "start", lambda t: t.run()),
    ]
    return service, calls, patches


def _run(patches, fn):
    for p in patches:
        p.start()
    try:
        fn()
    finally:
        for p in patches:
            p.stop()


def test_main_email_is_the_default_login_and_reaches_the_worker():
    service = KeeperService(_Config())
    assert service._login_user == "me@example.com"
    assert service._worker._user == "me@example.com"


def test_click_signs_in_then_reloads_the_index():
    service, calls, patches = _service_with_alert(clicked=True)
    service._index_error_until = 10**9
    _run(patches, service._on_login_required)
    assert calls["alerts"] == 1
    assert calls["logins"] == ["me@example.com"]
    assert calls.get("refreshed") is True
    assert service._index_error_until == 0.0
    assert service._login_busy is False and service._login_quiet_until == 0.0


def test_dismissed_alert_does_not_sign_in_and_is_not_repeated_right_away():
    service, calls, patches = _service_with_alert(clicked=False)

    def twice():
        service._on_login_required()
        service._on_login_required()

    _run(patches, twice)
    assert calls["alerts"] == 1
    assert calls["logins"] == []
    assert service._login_busy is False


def test_failed_sign_in_reports_and_allows_a_later_alert():
    service, calls, patches = _service_with_alert(clicked=True, login_result=(False, "Timed out"))
    _run(patches, service._on_login_required)
    assert calls["logins"] == ["me@example.com"]
    assert "refreshed" not in calls
    assert service._login_busy is False
    assert service._login_quiet_until > 0  # quiet period still applies


def _search_error(service):
    with mock.patch.object(service, "_fillers", lambda: []):
        try:
            service._search("acme")
        except KeeperError as exc:
            return str(exc)
    return ""


def test_search_while_the_alert_waits_for_a_click_says_logged_out_not_in_progress():
    seen = {}

    def alert(_title, _body):
        seen["error"] = _search_error(service)
        return False

    service, _calls, patches = _service_with_alert(clicked=False)
    patches[0] = mock.patch.object(keeperservice, "_notify_action", alert)
    _run(patches, service._on_login_required)
    assert "logged out" in seen["error"] and "in progress" not in seen["error"]


def test_tray_sign_in_works_while_the_logged_out_alert_is_showing():
    def alert(_title, _body):
        service.ui_login()
        return False

    service, calls, patches = _service_with_alert(clicked=False)
    patches[0] = mock.patch.object(keeperservice, "_notify_action", alert)
    _run(patches, service._on_login_required)
    assert calls["logins"] == ["me@example.com"]


def test_clicking_the_alert_during_a_tray_sign_in_does_not_start_a_second_one():
    service, calls, patches = _service_with_alert(clicked=True)
    service._login_running = True
    _run(patches, service._on_login_required)
    assert calls["logins"] == []
    assert service._login_running is True  # still the tray's sign-in


def test_search_during_a_sign_in_says_in_progress():
    seen = {}

    def login(_user, on_notice=None):
        seen["error"] = _search_error(service)
        return False, "Timed out"

    service, _calls, patches = _service_with_alert(clicked=True)
    patches[1] = mock.patch.object(keeperservice, "run_login", login)
    _run(patches, service._on_login_required)
    assert "in progress" in seen["error"]


def test_logged_out_alert_has_one_sign_in_button():
    done = mock.Mock(stdout="default\n")
    with mock.patch.object(keeperservice.shutil, "which", return_value="/usr/bin/notify-send"), \
            mock.patch.object(keeperservice.subprocess, "run", return_value=done) as run, \
            mock.patch.object(keeperservice.NotifyHooks, "notify_action", None):
        assert keeperservice._notify_action("Keeper is logged out", "Click") is True
    actions = [arg for arg in run.call_args.args[0] if str(arg).startswith("--action=")]
    assert actions == ["--action=default=Sign in to Keeper"]


def test_code_prompt_falls_back_to_tk_when_kdialog_is_missing():
    from workshortcuts import keeper_login

    with mock.patch.object(keeper_login.subprocess, "run", side_effect=FileNotFoundError), \
            mock.patch.object(keeper_login, "notify"), \
            mock.patch.object(keeper_login, "_ask_code_tk", return_value="123456"):
        assert keeper_login.ask_code_with_dialog() == "123456"
