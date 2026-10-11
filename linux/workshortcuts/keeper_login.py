"""Sign in to Keeper with SSO, doing the browser, clipboard and push steps for the user.

The link is opened in the default browser and the clipboard is watched for the token that
the SSO page's "Copy login token" button puts there. The user still signs in with their
identity provider and clicks that button. For two-factor it sends a Keeper or Duo push and
waits: Keeper tells the sign-in about the approval over a websocket, so nothing is polled
and nothing is typed. If there is no push method it asks for an authenticator code in a
small dialog.

This uses the ``keepersdk`` package, because Keeper Commander has no way to learn that a
push was approved. The SDK works on a temporary copy of Commander's config file. Only after
a successful sign-in is the new session (``clone_code``) written back to Commander's config,
so a failed attempt cannot damage it and the Keeper worker can pick the session up as usual.

Steps that cannot be done that way (device approval, SMS, security keys, master password)
are not automated: the sign-in stops and says what is needed.

Runs as its own process, like ``keeper_worker``. The one line on stdout is JSON:
``{"ok": true}`` or ``{"ok": false, "error": "..."}``. Nothing secret is printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Callable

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

# SSO login tokens are long base64url strings. Anything else on the clipboard is ignored.
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{64,}")

DEFAULT_TIMEOUT_S = 300
_PUSH_WAIT_S = 180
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
        self._sleep = sleep
        self._now = now
        self._push_failed: set = set()
        self._pushed_step = None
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
            elif isinstance(step, LoginStepDeviceApproval) or isinstance(step, LoginStepSsoDataKey):
                self._stop("device approval")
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
        # A token already on the clipboard is from before this sign-in, so only a change counts.
        seen = self._read_clipboard()
        if not self._opened:
            self._opened = True
            self._open_url(step.sso_login_url)
        while self._now() < deadline:
            text = self._read_clipboard()
            if text != seen and looks_like_sso_token(text):
                try:
                    step.set_sso_token(text.strip())
                    return
                except Exception as exc:
                    # Something token-shaped that Keeper does not accept; wait for another copy.
                    self._code_error = f" ({_reason(exc)})"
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
            pushes = getattr(self._login, "push_notifications", None)
            if pushes is not None:
                pushes.register_callback(_log_push_event)
            self._notify("Keeper sign-in", "Approve the sign-in push on your phone.")
            return True
        return False

    def _wait_for_push(self, step) -> None:
        deadline = self._now() + self._push_wait_s
        while self._now() < deadline:
            if self._login.login_step is not step:
                return  # the approval arrived and the SDK moved on
            self._sleep(self._poll_s)
        self.blocked = "Timed out waiting for the push approval on your phone."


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
    if sys.platform == "win32":
        print(f"{title}: {body}", file=sys.stderr, flush=True)  # the daemon's tray icon tells the user
        return
    subprocess.Popen(
        ["notify-send", "--app-name=Work Shortcuts", title, body],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def ask_code_with_dialog() -> str:
    """Ask for the two-factor code in a KDE dialog. Empty if it is closed or times out."""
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


def commander_config_path() -> str:
    """Where Commander keeps its config: the same lookup order as Commander itself.

    Commander is not imported here: it and keepersdk define the same protobuf files and
    cannot be loaded into one process.
    """
    path = os.environ.get("KEEPER_CONFIG_FILE")
    if path:
        return path
    if os.path.isfile("config.json"):
        return os.path.abspath("config.json")
    return os.path.join(os.path.expanduser("~"), ".keeper", "config.json")


def read_config(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fp:
            data = json.load(fp)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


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

    workdir = ""
    try:
        from keepersdk.authentication import configuration, endpoint, login_auth

        fix_push_shutdown()
        config_path = commander_config_path()
        user = (read_config(config_path).get("user") or args.user) if os.path.isfile(config_path) else args.user
        if not user:
            send({"ok": False, "error": "No Keeper username is configured."})
            return 2

        workdir = tempfile.mkdtemp(prefix="workshortcuts-keeper-")
        sdk_config = os.path.join(workdir, "config.json")
        shutil.copyfile(config_path, sdk_config)
        os.chmod(sdk_config, 0o600)

        storage = configuration.JsonConfigurationStorage(configuration.JsonFileLoader(sdk_config))
        login = login_auth.LoginAuth(endpoint.KeeperEndpoint(storage))
        flow = SignIn(login, open_in_browser, read_wayland_clipboard, ask_code_with_dialog, notify, timeout_s=args.timeout)
        try:
            login.login(user)
            ok = flow.run()
            if ok:
                login.login_step.take_keeper_auth().close()
        finally:
            login.close()
        if not ok:
            send({"ok": False, "error": flow.blocked or "Keeper sign-in did not finish."})
            return 1
        if not save_session(sdk_config, config_path):
            send({"ok": False, "error": "Signed in, but Keeper did not return a session that can be saved."})
            return 1
    except Exception as exc:
        send({"ok": False, "error": f"Keeper sign-in is not available ({type(exc).__name__}: {str(exc)[:80]})."})
        return 2
    finally:
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)
    send({"ok": True})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
