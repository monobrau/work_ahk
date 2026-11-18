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
CONFIG_EXAMPLE_PATH = REPO_ROOT / "config.ini.example"


def install_root() -> Path:
    """The copy Fedora and Omarchy run. A git checkout used for editing stays separate."""
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "WorkShortcuts" / "app"
    data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(data).expanduser().resolve() / "workshortcuts"


def install_record_path() -> Path:
    """Commit, branch, and origin for the installed copy. Kept beside config.ini, not in the tree."""
    return USER_DATA_DIR / "install.json"


def cache_dir() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "WorkShortcuts" / "cache"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base).expanduser().resolve() / "workshortcuts"


def running_as_install() -> bool:
    """True when this process is the installed copy, not a git checkout."""
    root = REPO_ROOT.resolve()
    try:
        installed = install_root().resolve()
    except OSError:
        return False
    return install_record_path().is_file() and root == installed and not (root / ".git").exists()


def config_path() -> Path:
    """Installed copies read ~/.config (or %LOCALAPPDATA%) so a tarball swap cannot touch settings.

    A checkout keeps using its own config.ini. A folder with no .git and no config.ini
    falls back to the saved settings, so an update that lands before this lookup
    still starts instead of crash-looping.
    """
    user = USER_DATA_DIR / "config.ini"
    if running_as_install():
        return user
    repo = REPO_ROOT / "config.ini"
    if (REPO_ROOT / ".git").exists() or repo.is_file() or not user.is_file():
        return repo
    return user


CONFIG_PATH = config_path()


def keeper_show_request() -> Path:
    """Touched by the start-menu launcher so a running Keeper Fill opens its search window."""
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime and sys.platform != "win32":
        return Path(runtime) / "keeper-fill-show"
    return USER_DATA_DIR / "keeper-fill-show"
