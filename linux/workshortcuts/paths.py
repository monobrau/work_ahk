"""Resolve project paths relative to the linux/ package root."""

from __future__ import annotations

from pathlib import Path

LINUX_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = LINUX_ROOT.parent
DATA_DIR = LINUX_ROOT / "data"
HOTSTRINGS_PATH = DATA_DIR / "hotstrings.json"
HOTKEYS_PATH = DATA_DIR / "hotkeys.json"
PHRASE_BANKS_PATH = DATA_DIR / "phrase_banks.json"
CONFIG_PATH = REPO_ROOT / "config.ini"
CONFIG_EXAMPLE_PATH = REPO_ROOT / "config.ini.example"
