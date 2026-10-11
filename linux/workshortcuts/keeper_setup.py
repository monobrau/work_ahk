"""First-run checks for Keeper Fill: packages, the Keeper email, and a saved session.

``python -m workshortcuts.keeper_setup status [--out FILE]`` reports what is missing.
With ``--out`` it writes an INI file that the AutoHotkey setup window reads. It must run
before the Keeper packages are installed, so they are only imported once they are there.

``python -m workshortcuts.keeper_setup setup`` is the terminal version for Linux: it
installs what is missing, asks for the email, and runs the same sign-in as the tray icon.
"""

from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys

from .config import Config, keeper_email

PACKAGES = {"keepercommander": "keepercommander", "keepersdk": "keepersdk", "PySide6": "PySide6"}


def missing_packages() -> list[str]:
    return [pip_name for module, pip_name in PACKAGES.items() if importlib.util.find_spec(module) is None]


def signed_in() -> bool:
    """Commander's config holds a session the daemon can reconnect with."""
    if importlib.util.find_spec("keepersdk") is None:
        return False
    from .keeper_login import commander_config_path, read_config

    data = read_config(commander_config_path())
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


def write_status(values: dict[str, str], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fp:
        fp.write("[status]\n")
        for key, value in values.items():
            fp.write(f"{key}={value}\n")


def _setup(config) -> int:
    missing = missing_packages()
    if missing:
        print(f"Installing {', '.join(missing)} ...")
        done = subprocess.run([sys.executable, "-m", "pip", "install", "--user", *missing])
        if done.returncode != 0 or missing_packages():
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
    ok, message = run_login(email, on_notice=lambda title, body: print(f"{title}: {body}", flush=True))
    print("Signed in. Keeper Fill is ready." if ok else f"Sign-in did not finish: {message}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Keeper Fill first-run setup")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("status", help="report what is missing")
    check.add_argument("--out", help="write the result to this INI file")
    sub.add_parser("setup", help="install, ask for the email, and sign in (terminal)")
    args = parser.parse_args(argv)

    config = Config()
    if args.command == "setup":
        return _setup(config)
    values = status(config)
    if args.out:
        write_status(values, args.out)
    else:
        for key, value in values.items():
            print(f"{key}={value}")
    return 0 if values["ready"] == "1" else 1


if __name__ == "__main__":
    raise SystemExit(main())
