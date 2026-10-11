"""Read/write config.ini (same schema as the AHK Config class)."""

from __future__ import annotations

import configparser
import threading
from pathlib import Path
from typing import Any

from .paths import CONFIG_EXAMPLE_PATH, CONFIG_PATH


class Config:
    """Thread-safe config.ini wrapper."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else CONFIG_PATH
        self._lock = threading.RLock()
        # Disable % interpolation so Teams/URL values with %XX stay literal.
        self._parser = configparser.ConfigParser(interpolation=None)
        self.reload()

    def reload(self) -> None:
        with self._lock:
            if not self.path.exists():
                if CONFIG_EXAMPLE_PATH.exists():
                    raise FileNotFoundError(
                        f"Configuration file not found: {self.path}\n"
                        f"Copy {CONFIG_EXAMPLE_PATH.name} to config.ini and configure it."
                    )
                raise FileNotFoundError(f"Configuration file not found: {self.path}")
            parser = configparser.ConfigParser(interpolation=None)
            parser.read(self.path, encoding="utf-8")
            self._parser = parser

    def get(self, section: str, key: str, default: str = "") -> str:
        with self._lock:
            if not self._parser.has_section(section):
                return default
            return self._parser.get(section, key, fallback=default)

    def get_int(self, section: str, key: str, default: int = 0) -> int:
        value = self.get(section, key, str(default))
        try:
            return int(value)
        except ValueError:
            return default

    def get_email(self, key: str) -> str:
        return self.get("Emails", key, "")

    def get_path(self, key: str) -> str:
        return self.get("Paths", key, "")

    def get_url(self, key: str) -> str:
        return self.get("URLs", key, "")

    def get_user_name(self) -> str:
        return self.get("User", "full_name", "User")

    def get_first_name(self) -> str:
        return self.get("User", "first_name", "User")

    def http_timeout_ms(self) -> int:
        return self.get_int("API", "http_timeout", 5000)

    def ai_timeout_s(self) -> float:
        return self.get_int("API", "ai_timeout", 8)

    def offline_threshold(self) -> int:
        return self.get_int("Settings", "offline_threshold", 21)

    def as_dict(self) -> dict[str, dict[str, str]]:
        with self._lock:
            return {
                section: dict(self._parser.items(section))
                for section in self._parser.sections()
            }

    def update_section(self, section: str, values: dict[str, Any]) -> None:
        with self._lock:
            if not self._parser.has_section(section):
                self._parser.add_section(section)
            for key, value in values.items():
                self._parser.set(section, key, str(value))
            self._write()

    def set_value(self, section: str, key: str, value: str) -> None:
        self.update_section(section, {key: value})

    def replace_all(self, data: dict[str, dict[str, Any]]) -> None:
        with self._lock:
            parser = configparser.ConfigParser(interpolation=None)
            for section, values in data.items():
                parser.add_section(section)
                for key, value in values.items():
                    parser.set(section, key, str(value))
            self._parser = parser
            self._write()

    def _write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as fh:
            fh.write("; Work Shortcuts Configuration File\n")
            fh.write("; DO NOT commit this file to version control\n\n")
            self._parser.write(fh)


def keeper_email(config: Any) -> str:
    """The Keeper login for a first sign-in: [Keeper] email, else the main work email."""
    return config.get("Keeper", "email", "") or config.get("Emails", "personal_riverrun", "")
