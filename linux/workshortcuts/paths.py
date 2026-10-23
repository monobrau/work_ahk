"""Resolve project paths relative to the linux/ package root."""

from __future__ import annotations

import os
import sys
from pathlib import Path

LINUX_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = LINUX_ROOT.parent
DATA_DIR = LINUX_ROOT / "data"  # shared defaults in git; each machine edits its own copy


def _user_data_dir() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "WorkShortcuts"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "workshortcuts"


USER_DATA_DIR = _user_data_dir()
HOTSTRINGS_PATH = USER_DATA_DIR / "hotstrings.json"
HOTKEYS_PATH = USER_DATA_DIR / "hotkeys.json"
PHRASE_BANKS_PATH = USER_DATA_DIR / "phrase_banks.json"
CONFIG_PATH = REPO_ROOT / "config.ini"
CONFIG_EXAMPLE_PATH = REPO_ROOT / "config.ini.example"


def keeper_show_request() -> Path:
    """Touched by the start-menu launcher so a running Keeper Fill opens its search window."""
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime and sys.platform != "win32":
        return Path(runtime) / "keeper-fill-show"
    return USER_DATA_DIR / "keeper-fill-show"
