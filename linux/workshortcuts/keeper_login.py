"""Sign in to Keeper with SSO, doing the browser, clipboard and push steps for the user.

The link is opened in the default browser and the clipboard is watched for the token that
the SSO page's "Copy login token" button puts there. The user still signs in with their
identity provider and clicks that button. For two-factor it sends a Keeper or Duo push and
waits: Keeper tells the sign-in about the approval over a websocket, so nothing is polled
and nothing is typed. If there is no push method it asks for an authenticator code in a
small dialog.

This uses the ``keepersdk`` package, because Keeper Commander has no way to learn that a
push was approved. The SDK keeps its own config file next to Commander's, started from
Commander's session. Only after a successful sign-in is the new session (``clone_code``)
written back to Commander's config, so a failed attempt cannot damage it and the Keeper
worker can pick the session up as usual. The sign-in then turns on persistent login for
30 days so the daemon can reconnect without asking again.

On a new PC Keeper asks to approve the device. That sends one Keeper push, checks back
every few seconds, and after a minute also has Keeper email an approval link.
SMS, security keys, and a master password are not automated: the sign-in stops
and says what is needed.

Runs as its own process, like ``keeper_worker``. The one line on stdout is JSON:
``{"ok": true}`` or ``{"ok": false, "error": "..."}``. Nothing secret is printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from typing import Callable

from keepersdk.authentication.login_auth import (
    DataKeyShareChannel,
    DeviceApprovalChannel,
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

from .keeperworker import NOTICE_PREFIX

SDK_CONFIG_NAME = "workshortcuts-sdk.json"

# SSO login tokens are long base64url strings. Anything else on the clipboard is ignored.
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{64,}")

DEFAULT_TIMEOUT_S = 300
_PUSH_WAIT_S = 180
_RESUME_EVERY_S = 15
_EMAIL_AFTER_S = 60  # device approval: send the email link too if the push has not been approved
_LOGOUT_TIMER_MIN = 30 * 24 * 60
_CODE_PROMPT_TIMEOUT_S = 120
_MAX_CODE_TRIES = 3

# Two-factor methods that can be approved with a push to the phone, best first.
_PUSH_CHANNELS = (
    (TwoFactorChannel.KeeperDNA, TwoFactorPushAction.KeeperDna),
    (TwoFactorChannel.DuoSecurity, TwoFactorPushAction.DuoPush),
)

# Two-factor methods where the user just reads a code, best first.
_CODE_CHANNELS = (
    TwoFactorChannel.Authenticator,
    TwoFactorChannel.DuoSecurity,
    TwoFactorChannel.RSASecurID,
    TwoFactorChannel.KeeperDNA,
    TwoFactorChannel.Backup,
)


def looks_like_sso_token(text: str) -> bool:
    return bool(_TOKEN.fullmatch(text.strip()))


def _log_push_event(event) -> bool:
    """Say which kind of message Keeper pushed (never its contents, which can hold tokens)."""
    if isinstance(event, dict):
        kind = event.get("event") or event.get("command") or event.get("message") or "?"
        print(f"Keeper push message: {str(kind)[:40]} (fields: {', '.join(sorted(map(str, event))[:8])})", file=sys.stderr, flush=True)
    return False


def _reason(exc: Exception) -> str:
    detail = str(getattr(exc, "message", "") or getattr(exc, "result_code", "") or exc)[:80]
    return f"{type(exc).__name__}: {detail}"


class SignIn:
    """Drives an SDK ``LoginAuth`` from the first step to a connected session."""

    def __init__(
        self,
        login,
        open_url: Callable[[str], None],
        read_clipboard: Callable[[], str],
        ask_code: Callable[[], str] = lambda: "",
        notify: Callable[[str, str], None] = lambda _title, _body: None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        push_wait_s: float = _PUSH_WAIT_S,
        poll_s: float = 0.5,
        resume_every_s: float = _RESUME_EVERY_S,
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        self._login = login
        self._open_url = open_url
        self._read_clipboard = read_clipboard
        self._ask_code = ask_code
        self._notify = notify
        self._timeout_s = timeout_s
        self._push_wait_s = push_wait_s
        self._poll_s = poll_s
        self._resume_every_s = resume_every_s
        self._approvals: dict[str, dict] = {}
        self._sleep = sleep
        self._now = now
        self._push_failed: set = set()
        self._pushed_step = None
        self._push_events: list = []
        self._sdk_push_handler = None
        self._push_listening = False
        self._push_channel_uid = None
        self._code_tries = 0
        self._code_error = ""
        self._opened = False
        self.blocked: str | None = None  # why the sign-in stopped, safe to show the user

    def run(self) -> bool:
        """True once Keeper has connected. Otherwise ``blocked`` says why not."""
        deadline = self._now() + self._timeout_s
        while self._now() < deadline:
            step = self._login.login_step
            if isinstance(step, LoginStepConnected):
                return True
            if isinstance(step, LoginStepError):
                self.blocked = f"Keeper refused the sign-in ({step.code}: {step.message})."
                return False
            if isinstance(step, LoginStepSsoToken):
                self._sso_token(step, deadline)
            elif isinstance(step, LoginStepTwoFactor):
                self._two_factor(step)
            elif isinstance(step, LoginStepDeviceApproval):
                self._device_approval(step)
            elif isinstance(step, LoginStepSsoDataKey):
                self._sso_data_key(step)
            elif isinstance(step, LoginStepPassword):
                self._stop("a master password")
            else:
                self._sleep(self._poll_s)  # still starting; the SDK moves the step along
            if self.blocked:
                return False
        self.blocked = self.blocked or "Keeper sign-in timed out."
        return False

    def _stop(self, what: str) -> None:
        self.blocked = f"Keeper needs {what}. Run `keeper login` in a terminal to finish."

    def _sso_token(self, step, deadline: float) -> None:
        # A token already copied (this attempt or the previous one) is tried first.
        # If Keeper rejects it, wait until the clipboard changes to a new one.
        seen = ""
        if not self._opened:
            self._opened = True
            self._open_url(step.sso_login_url)
        while self._now() < deadline:
            text = self._read_clipboard()
            if text != seen and looks_like_sso_token(text):
                print("Submitting the Keeper login token from the clipboard", file=sys.stderr, flush=True)
                try:
                    step.set_sso_token(text.strip())
                    return
                except Exception as exc:
                    # Something token-shaped that Keeper does not accept; wait for another copy.
                    self._code_error = f" ({_reason(exc)})"
                    print(f"Keeper rejected the login token ({_reason(exc)})", file=sys.stderr, flush=True)
                    seen = text
            self._sleep(self._poll_s)
        self.blocked = "Timed out waiting for the login token. Click \"Copy login token\" on the SSO page."

    def _two_factor(self, step) -> None:
        channels = step.get_channels()
        offered = ", ".join(f"{c.channel_type.name} {c.channel_name or ''}".strip() for c in channels)
        print(f"Keeper offers these two-factor methods: {offered or 'none'}", file=sys.stderr, flush=True)
        if self._send_push(step, channels):
            self._wait_for_push(step)
            return
        channel = next((c for kind in _CODE_CHANNELS for c in channels if c.channel_type == kind), None)
        if channel is None:
            self._stop("a two-factor method this tool cannot do (SMS or a security key)")
            return
        if self._code_tries >= _MAX_CODE_TRIES:
            self.blocked = f"Keeper did not accept the two-factor code{self._code_error}."
            return
        code = "".join(self._ask_code().split())
        if not code:
            self.blocked = "No two-factor code was entered."
            return
        self._code_tries += 1
        try:
            remember_approval(step, channel)
            step.send_code(channel.channel_uid, code)
        except Exception as exc:
            # Usually a wrong code. run() calls this step again, up to the limit above.
            self._code_error = f" ({_reason(exc)})"

    def _send_push(self, step, channels) -> bool:
        """Send one push for this step. The same push is waited on if this is called again."""
        if self._pushed_step is step:
            return True
        for kind, action in _PUSH_CHANNELS:
            channel = next((c for c in channels if c.channel_type == kind and kind not in self._push_failed), None)
            if channel is None:
                continue
            try:
                remember_approval(step, channel)
                step.send_push(channel.channel_uid, action)
            except Exception as exc:
                self._push_failed.add(kind)
                print(f"Could not send a {kind.name} push ({_reason(exc)}); trying another method", file=sys.stderr, flush=True)
                continue
            self._pushed_step = step
            self._push_channel_uid = channel.channel_uid
            # The SDK applies the approval inside the websocket thread. Doing the REST call
            # there throws (and the SDK drops the exception), so the sign-in sits until this
            # wait times out even though the phone already approved. Take that callback off
            # the socket and run it here instead.
            pushes = getattr(self._login, "push_notifications", None)
            handler = getattr(step, "push_handler", None)
            if pushes is not None and not self._push_listening:
                if handler is not None:
                    pushes.remove_callback(handler)
                    self._sdk_push_handler = handler
                pushes.register_callback(self._capture_push)
                self._push_listening = True
            self._notify("Keeper sign-in", "Approve the sign-in push on your phone.")
            return True
        return False

    def _capture_push(self, event) -> bool:
        _log_push_event(event)
        if isinstance(event, dict):
            self._push_events.append(event)
        return False

    def _apply_push_events(self, step) -> None:
        handler = self._sdk_push_handler
        while self._push_events:
            event = self._push_events.pop(0)
            # A Duo approval carries the one-time code and a login token. The SDK
            # resumes with the token and never sends the code, so Keeper still
            # wants two-factor and the sign-in stops.
            submit_error = None
            try:
                submitted = self._submit_push_passcode(step, event)
            except Exception as exc:
                submitted = False
                submit_error = exc
            if submitted:
                continue
            if handler is not None:
                try:
                    handler(event)
                    continue
                except Exception as exc:
                    submit_error = exc
            if submit_error is not None:
                print(f"Could not apply the push approval ({_reason(submit_error)})", file=sys.stderr, flush=True)
                if self._login.login_step is step:
                    self.blocked = f"Keeper did not accept the push approval ({_reason(submit_error)})."
                return

    def _submit_push_passcode(self, step, event) -> bool:
        if not isinstance(event, dict) or event.get("event") != "received_totp":
            return False
        code = str(event.get("passcode") or "").strip()
        uid = self._push_channel_uid
        if not code or not uid:
            return False
        token = event.get("encryptedLoginToken")
        if isinstance(token, str) and token and hasattr(step, "_login_token"):
            from keepersdk import utils

            step._login_token = utils.base64_url_decode(token)
        print("Keeper approved the push; submitting the code", file=sys.stderr, flush=True)
        step.send_code(uid, code)
        return True

    def _wait_for_push(self, step) -> None:
        self._wait_for_step(step, "Timed out waiting for the push approval on your phone.", ask_code_after=45)

    def _submit_typed_code(self, step) -> None:
        """The Duo push sometimes never comes back over the socket. A typed code still finishes it."""
        uid = self._push_channel_uid
        if not uid:
            return
        code = "".join(self._ask_code().split())
        if not code:
            return
        print("Submitting the two-factor code", file=sys.stderr, flush=True)
        try:
            step.send_code(uid, code)
        except Exception as exc:
            print(f"Keeper did not accept the two-factor code ({_reason(exc)})", file=sys.stderr, flush=True)
            if self._login.login_step is step:
                self.blocked = f"Keeper did not accept the two-factor code ({_reason(exc)})."

    def _device_approval(self, step) -> None:
        self._approve(
            "device",
            step,
            push=lambda: step.send_push(DeviceApprovalChannel.KeeperPush),
            email=lambda: step.send_push(DeviceApprovalChannel.Email),
        )

    def _sso_data_key(self, step) -> None:
        self._approve("data_key", step, push=lambda: step.request_data_key(DataKeyShareChannel.KeeperPush))

    def _approve(self, kind: str, step, push: Callable[[], None], email: Callable[[], None] | None = None) -> None:
        """Ask for approval once, then check back every few seconds until it is given.

        Checking back is ``resume()``, the same as pressing Enter in Keeper Commander. Each
        check gives the step a new object, so the push and the email are tracked by kind and
        sent once per sign-in. The approval belongs to this device, which is kept between
        attempts, so an approval that lands after a timeout still counts next time.
        """
        state = self._approvals.get(kind)
        if state is None:
            state = self._approvals[kind] = {
                "until": self._now() + self._push_wait_s,
                "email_at": self._now() + _EMAIL_AFTER_S,
            }
            try:
                push()
                self._notify("Keeper sign-in", "Approve this device in the Keeper app on your phone.")
            except Exception as exc:
                print(f"Could not send the Keeper approval push ({_reason(exc)})", file=sys.stderr, flush=True)
                if email is None:
                    self.blocked = f"Keeper needs device approval and could not send a push ({_reason(exc)})."
                    return
                state["email_at"] = self._now()
        if email is not None and not state.get("emailed") and self._now() >= state["email_at"]:
            state["emailed"] = True
            try:
                email()
                self._notify("Keeper sign-in", "Keeper emailed you a link to approve this device. Click it, then wait here.")
            except Exception as exc:
                print(f"Could not send the device approval email ({_reason(exc)})", file=sys.stderr, flush=True)
        if self._now() >= state["until"]:
            self.blocked = "Timed out waiting for device approval. Approve it in the Keeper app or the email, then sign in again."
            return
        check_at = self._now() + self._resume_every_s
        while self._now() < check_at:
            if self._login.login_step is not step:
                return  # approved, and the SDK moved on by itself
            self._sleep(self._poll_s)
        try:
            step.resume()
        except Exception as exc:
            print(f"Device approval is not finished yet ({_reason(exc)})", file=sys.stderr, flush=True)

    def _wait_for_step(self, step, timeout_message: str, ask_code_after: float | None = None) -> None:
        deadline = self._now() + self._push_wait_s
        ask_at = None if ask_code_after is None else self._now() + ask_code_after
        while self._now() < deadline:
            if self._login.login_step is not step:
                return  # the approval arrived and the SDK moved on
            self._apply_push_events(step)
            if self.blocked or self._login.login_step is not step:
                return
            if ask_at is not None and self._now() >= ask_at:
                ask_at = None
                self._submit_typed_code(step)
                if self.blocked or self._login.login_step is not step:
                    return
            self._sleep(self._poll_s)
        self.blocked = timeout_message


def remember_approval(step, channel) -> None:
    """Ask Keeper to remember this approval for up to 30 days, or as long as the method allows.

    Without this Keeper asks for two-factor again on every login, so a daemon restart
    would need another push.
    """
    longest = getattr(channel, "max_expiration", TwoFactorDuration.EveryLogin)
    step.duration = min(TwoFactorDuration.Every30Days, longest)


def open_in_browser(url: str) -> None:
    if sys.platform == "win32":
        import webbrowser

        webbrowser.open(url)
        return
    subprocess.Popen(
        ["xdg-open", url],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def notify(title: str, body: str) -> None:
    if sys.platform == "win32" or os.environ.get("WORKSHORTCUTS_NOTICE_STDERR"):
        # The caller reads this line while the sign-in runs and shows it itself.
        print(f"{NOTICE_PREFIX}{title}\t{body}", file=sys.stderr, flush=True)
        return
    subprocess.Popen(
        ["notify-send", "--app-name=Work Shortcuts", title, body],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def ask_code_with_dialog() -> str:
    """Ask for the two-factor code in a KDE dialog (Tk without kdialog). Empty if it is closed or times out."""
    # The dialog opens without focus and can hide behind other windows, so say that it is there.
    notify("Keeper sign-in", "Enter your two-factor code in the dialog (check behind other windows).")
    if sys.platform == "win32":
        return _ask_code_tk()
    try:
        done = subprocess.run(
            ["kdialog", "--title", "Keeper sign-in", "--inputbox", "Enter the two-factor code from your authenticator app:"],
            capture_output=True,
            text=True,
            timeout=_CODE_PROMPT_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return _ask_code_tk()  # no kdialog (not KDE): use the Tk prompt
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _ask_code_tk() -> str:
    import tkinter as tk
    from tkinter import simpledialog

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        return (simpledialog.askstring("Keeper sign-in", "Enter the two-factor code from your authenticator app:", parent=root) or "").strip()
    finally:
        root.destroy()


def read_wayland_clipboard() -> str:
    if sys.platform == "win32":
        return _read_tk_clipboard()
    try:
        done = subprocess.run(
            ["wl-paste", "--no-newline"],
            capture_output=True,
            text=True,
            timeout=2,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout if done.returncode == 0 else ""


def _read_tk_clipboard() -> str:
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    try:
        return root.clipboard_get()
    except tk.TclError:  # empty, or not text
        return ""
    finally:
        root.destroy()


def fix_push_shutdown() -> None:
    """Stop the SDK from deadlocking when the push approval finishes the sign-in.

    The approval arrives on the SDK's websocket thread and completes the login there. Completing
    it shuts the websocket down, and the SDK waits for that shutdown to finish on the same thread
    that has to run it, so the sign-in never returned. Here the shutdown is requested without
    waiting for it.
    """
    import asyncio

    from keepersdk import background
    from keepersdk.authentication import notifications

    def shutdown(self) -> None:
        self.use_pushes = False
        asyncio.run_coroutine_threadsafe(self.close_ws(), loop=background.get_loop())
        notifications.FanOut.shutdown(self)

    notifications.BasePushNotifications.shutdown = shutdown


def stop_push_loop() -> None:
    """Cancel the SDK's background websocket before this process exits.

    The approval asks that socket to close and does not wait, because waiting on
    the socket's own thread never returns. Quitting with the socket still open
    makes Python report the leftover tasks, which looks like the sign-in failed.
    """
    import asyncio

    try:
        from keepersdk import background
    except Exception:
        return
    loop = getattr(background, "_loop", None)
    thread = getattr(background, "_thread", None)
    if loop is None or thread is None or not thread.is_alive() or loop.is_closed():
        return

    async def drain() -> None:
        current = asyncio.current_task()
        pending = [task for task in asyncio.all_tasks(loop) if task is not current]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending, timeout=2)

    try:
        asyncio.run_coroutine_threadsafe(drain(), loop).result(timeout=3)
    except Exception:
        pass
    try:
        background.stop()
    except Exception:
        pass


def commander_config_path() -> str:
    """Where Commander keeps its config: the same lookup order as Commander itself.

    Commander is not imported here: it and keepersdk define the same protobuf files and
    cannot be loaded into one process.

    Order matches keepercommander.utils.get_default_path: KEEPER_CONFIG_FILE, ./config.json,
    an existing ~/.keeper directory, then the platform data dir (on Windows,
    %LOCALAPPDATA%\\.keeper).
    """
    path = os.environ.get("KEEPER_CONFIG_FILE")
    if path:
        return path
    if os.path.isfile("config.json"):
        return os.path.abspath("config.json")
    legacy_dir = os.path.join(os.path.expanduser("~"), ".keeper")
    if os.path.isdir(legacy_dir):
        return os.path.join(legacy_dir, "config.json")
    try:
        import platformdirs

        base = platformdirs.user_data_dir()
    except Exception:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, ".keeper", "config.json")


def read_config(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fp:
            data = json.load(fp)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def prepare_sdk_config(config_path: str) -> str:
    """The SDK's own config file, next to Commander's. Started from Commander's session once.

    It is kept between attempts: a new PC registers its device here, and the device
    approval the user gives belongs to that device, so it must not be thrown away when an
    attempt times out.
    """
    sdk_config = os.path.join(os.path.dirname(config_path), SDK_CONFIG_NAME)
    if not os.path.isfile(sdk_config):
        seed = read_config(config_path) if os.path.isfile(config_path) else {}
        if seed.get("config_storage", "file") != "file":
            seed = {}  # the device is in the OS keychain, which the SDK cannot read
        fd = os.open(sdk_config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            json.dump(seed, fp)
    return sdk_config


def stay_logged_in(auth) -> None:
    """Keep the session for 30 days without signing in again (Commander's ``this-device``
    ``register``, ``persistent-login on`` and ``timeout 30d``). An administrator can forbid
    this; the sign-in still counts if any of it is refused.
    """
    from keepersdk.authentication import keeper_auth

    for what, action in (
        ("register this device", lambda: keeper_auth.register_data_key_for_device(auth)),
        ("turn on persistent login", lambda: keeper_auth.set_user_setting(auth, "persistent_login", "1")),
        ("set the 30-day timeout", lambda: keeper_auth.set_user_setting(auth, "logout_timer", str(_LOGOUT_TIMER_MIN))),
    ):
        try:
            action()
        except Exception as exc:
            print(f"Could not {what} ({_reason(exc)})", file=sys.stderr, flush=True)


def _commander_major() -> int:
    """Major version of the installed Keeper Commander, 0 when it is not installed."""
    from importlib import metadata

    try:
        return int(metadata.version("keepercommander").split(".")[0])
    except (metadata.PackageNotFoundError, ValueError):
        return 0


def save_session(sdk_config_path: str, config_path: str) -> bool:
    """Copy the new session from the SDK's config copy into Commander's flat config file.

    Only the device and session values are replaced; every other key is kept.
    """
    from keepersdk.authentication import configuration

    config = configuration.JsonConfigurationStorage(configuration.JsonFileLoader(sdk_config_path)).get()
    user = config.last_login
    server = config.last_server
    uc = config.users().get(user) if user else None
    udc = uc.last_device if uc else None
    dc = config.devices().get(udc.device_token) if udc else None
    sc = dc.get_server_info().get(server) if dc else None
    clone_code = sc.clone_code if sc else None
    if not (dc and clone_code and dc.private_key):
        return False

    current = read_config(config_path)
    # Commander ignores these keys when config_storage points at the OS keychain,
    # and that keychain session is what goes stale after a network change.
    current.pop("encrypted_data", None)
    if _commander_major() >= 18:
        current["config_storage"] = "file"
    else:
        current.pop("config_storage", None)  # 17.x only accepts a storage URL here and refuses "file"
    current.update({
        "server": server,
        "user": user,
        "device_token": dc.device_token,
        "private_key": dc.private_key,
        "clone_code": clone_code,
    })
    tmp = f"{config_path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fp:
        json.dump(current, fp, indent=2)
    os.replace(tmp, config_path)
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--user", default="", help="Keeper login to use when Commander's config has none")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    args = parser.parse_args(argv)

    if os.environ.get("WORKSHORTCUTS_KEEPER_DEBUG"):
        import logging

        logging.basicConfig(stream=sys.stderr, level=logging.DEBUG, format="%(name)s %(levelname)s %(message)s")

    protocol = sys.stdout
    sys.stdout = sys.stderr  # libraries print progress text; stdout is only for the result line

    def send(payload: dict) -> None:
        protocol.write(json.dumps(payload, separators=(",", ":")) + "\n")
        protocol.flush()

    try:
        from keepersdk.authentication import configuration, endpoint, login_auth

        fix_push_shutdown()
        try:
            return _run_sign_in(send, args, login_auth, configuration, endpoint)
        finally:
            stop_push_loop()
    except Exception as exc:
        send({"ok": False, "error": f"Keeper sign-in is not available ({type(exc).__name__}: {str(exc)[:80]})."})
        return 2


def _run_sign_in(send, args, login_auth, configuration, endpoint) -> int:
    config_path = commander_config_path()
    user = (read_config(config_path).get("user") or args.user) if os.path.isfile(config_path) else args.user
    if not user:
        send({"ok": False, "error": "No Keeper username is configured."})
        return 2

    os.makedirs(os.path.dirname(config_path), exist_ok=True)
    sdk_config = prepare_sdk_config(config_path)

    storage = configuration.JsonConfigurationStorage(configuration.JsonFileLoader(sdk_config))
    login = login_auth.LoginAuth(endpoint.KeeperEndpoint(storage))
    flow = SignIn(login, open_in_browser, read_wayland_clipboard, ask_code_with_dialog, notify, timeout_s=args.timeout)
    try:
        login.login(user)
        ok = flow.run()
        if ok:
            auth = login.login_step.take_keeper_auth()
            try:
                stay_logged_in(auth)
            finally:
                auth.close()
    finally:
        login.close()
    if not ok:
        send({"ok": False, "error": flow.blocked or "Keeper sign-in did not finish."})
        return 1
    if not save_session(sdk_config, config_path):
        send({"ok": False, "error": "Signed in, but Keeper did not return a session that can be saved."})
        return 1
    send({"ok": True})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
