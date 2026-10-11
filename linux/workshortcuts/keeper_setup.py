"""First-run checks for Keeper Fill: packages, the Keeper email, and a saved session.

``python -m workshortcuts.keeper_setup status [--out FILE]`` reports what is missing.
With ``--out`` it writes an INI file that the AutoHotkey setup window reads. It must run
before the Keeper packages are installed, so they are only imported once they are there.

``python -m workshortcuts.keeper_setup setup`` sets everything up: in a window when there is
a desktop session, else in the terminal (``--terminal`` forces that). Both install what is
missing, ask for the email, and run the same sign-in as the tray icon.

``python -m workshortcuts.keeper_setup window`` opens just the window.
"""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import os
import site
import subprocess
import sys
import sysconfig
from pathlib import Path
from typing import Callable

from .config import Config, keeper_email

PACKAGES = {"keepercommander": "keepercommander", "keepersdk": "keepersdk", "PySide6": "PySide6"}
# What gets installed. Commander 17.x and 18.x both work (index, records, history, sign-in and
# session reuse were run on 17.2.16 and 18.1.8); it is held below 19 until that is tested.
PIP_SPECS = {
    "keepercommander": "keepercommander>=17.2,<19",
    "keepersdk": "keepersdk>=1.2,<2",
    "PySide6": "PySide6",
}


def missing_packages() -> list[str]:
    return [pip_name for module, pip_name in PACKAGES.items() if importlib.util.find_spec(module) is None]


def _session() -> dict:
    if importlib.util.find_spec("keepersdk") is None:
        return {}
    from .keeper_login import commander_config_path, read_config

    return read_config(commander_config_path())


def signed_in() -> bool:
    """Commander's config holds a session the daemon can reconnect with."""
    data = _session()
    return data.get("config_storage", "file") == "file" and all(
        data.get(key) for key in ("user", "device_token", "private_key", "clone_code")
    )


def status(config) -> dict[str, str]:
    missing = missing_packages()
    email = keeper_email(config)
    logged_in = not missing and signed_in()
    return {
        "missing": " ".join(missing),
        "email": email,
        "signed_in": "1" if logged_in else "0",
        "ready": "1" if not missing and email and logged_in else "0",
    }


def needs_setup(config) -> bool:
    """True on a machine that was never set up. A session that merely expired is not this: the
    daemon offers a one-click sign-in for that."""
    if config.get_int("Keeper", "setup_prompt", 1) == 0:
        return False
    if missing_packages() or not keeper_email(config):
        return True
    data = _session()
    return not (data.get("user") and data.get("device_token"))


def write_status(values: dict[str, str], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fp:
        fp.write("[status]\n")
        for key, value in values.items():
            fp.write(f"{key}={value}\n")


def _externally_managed() -> bool:
    """Arch and others refuse pip installs into a distro-owned Python unless told otherwise."""
    return (Path(sysconfig.get_path("stdlib")) / "EXTERNALLY-MANAGED").exists()


def _see_user_site() -> None:
    """A user site folder created by this very install is not on sys.path until Python restarts."""
    folder = site.getusersitepackages()
    if os.path.isdir(folder) and folder not in sys.path:
        site.addsitedir(folder)
    importlib.invalidate_caches()


def install_packages(missing: list[str], on_line: Callable[[str], None] = lambda _line: None) -> bool:
    """pip install --user the missing packages, streaming pip's output to ``on_line``."""
    specs = [PIP_SPECS.get(name, name) for name in missing]
    flags = ["--break-system-packages"] if _externally_managed() else []  # --user keeps it out of /usr
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "pip", "install", "--user", *flags, *specs],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        on_line(f"Could not run pip: {exc}")
        return False
    assert proc.stdout is not None
    for line in proc.stdout:
        on_line(line.rstrip("\n"))
    code = proc.wait()
    _see_user_site()
    return code == 0 and not missing_packages()


def describe(line: str) -> str | None:
    """What a sign-in progress line means for the person watching, or None to keep it in the details."""
    lowered = line.lower()
    if lowered.startswith("submitting the keeper login token"):
        return "Login token received. Keeper is checking it."
    if lowered.startswith("keeper rejected the login token"):
        return (
            "Keeper did not accept that token. A token copied earlier has expired, which is normal. "
            'Click "Copy login token" on the Keeper page again.'
        )
    if lowered.startswith("keeper offers these two-factor methods"):
        return "Signed in with your company login. Now approve the newest push on your phone."
    if lowered.startswith("could not send a") and "push" in lowered:
        return "The push could not be sent, so you may be asked for a code instead."
    return None


def describe_notice(title: str, body: str) -> str:
    """The sign-in's own prompts, with what to do when the first way does not work."""
    lowered = body.lower()
    if "approve this device" in lowered:
        return (
            "This computer is new to Keeper, so Keeper has to approve it.\n"
            "• Approve the request in the Keeper app on your phone (or the Keeper web vault).\n"
            "• If nothing arrives, ask a Keeper admin to approve the new device in the Admin Console, "
            "under Devices.\nThis window keeps checking."
        )
    if "emailed you a link" in lowered:
        return "Keeper also emailed you an approval link. Click it, then wait here."
    if "approve the sign-in push" in lowered:
        return "Approve the sign-in push on your phone."
    return body


def _setup_terminal(config) -> int:
    missing = missing_packages()
    if missing:
        print(f"Installing {', '.join(missing)} ...")
        if not install_packages(missing, print):
            print("Installing the Keeper packages failed. Fix the pip error above and run this again.")
            return 1
    email = keeper_email(config)
    if not email:
        email = input("Your Keeper login email: ").strip()
        if not email:
            print("No email entered.")
            return 1
        config.set_value("Keeper", "email", email)
    if signed_in():
        print("Keeper is already signed in. Keeper Fill is ready.")
        return 0
    from .keeperworker import run_login

    print("Signing in to Keeper. Your browser will open: sign in, then click \"Copy login token\".")

    def notice(title: str, body: str) -> None:
        print(f"{title}: {describe_notice(title, body)}", flush=True)

    def progress(line: str) -> None:
        meaning = describe(line)
        if meaning:
            print(meaning, flush=True)

    ok, message = run_login(email, on_notice=notice, on_line=progress)
    print("Signed in. Keeper Fill is ready." if ok else f"Sign-in did not finish: {message}")
    return 0 if ok else 1


def gui_available() -> bool:
    return (
        importlib.util.find_spec("PySide6") is not None
        and bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Keeper Fill first-run setup")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("status", help="report what is missing")
    check.add_argument("--out", help="write the result to this INI file")
    setup = sub.add_parser("setup", help="install, ask for the email, and sign in")
    setup.add_argument("--terminal", action="store_true", help="do it in this terminal even if a window is possible")
    sub.add_parser("window", help="open the setup window")
    args = parser.parse_args(argv)

    config = Config()
    if args.command == "window" or (args.command == "setup" and not args.terminal and gui_available()):
        from .keeper_setup_qt import run_window

        return run_window(config)
    if args.command == "setup":
        return _setup_terminal(config)
    values = status(config)
    if args.out:
        write_status(values, args.out)
    else:
        for key, value in values.items():
            print(f"{key}={value}")
    return 0 if values["ready"] == "1" else 1


if __name__ == "__main__":
    raise SystemExit(main())
