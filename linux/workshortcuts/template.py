"""Minimal template engine for hotstring/hotkey text."""

from __future__ import annotations

import random
import re
from datetime import datetime
from typing import Any
from urllib.parse import quote

from .config import Config

_TOKEN_RE = re.compile(r"\{\{([^{}]+)\}\}")


def get_time_greeting(rng: random.Random | None = None) -> str:
    rng = rng or random.Random()
    hour = datetime.now().hour
    morning = ["Good morning", "Morning", "Hope you're having a great morning"]
    afternoon = ["Good afternoon", "Afternoon", "Hope your afternoon is going well"]
    evening = ["Good evening", "Evening", "Hope you're having a nice evening"]
    if 5 <= hour < 12:
        return rng.choice(morning)
    if 12 <= hour < 18:
        return rng.choice(afternoon)
    return rng.choice(evening)


def tidy(text: str) -> str:
    """Collapse the blank lines an empty optional token leaves behind."""
    while "\n\n\n" in text:
        text = text.replace("\n\n\n", "\n\n")
    return text


def is_friday() -> bool:
    return datetime.now().weekday() == 4


class TemplateEngine:
    def __init__(
        self,
        config: Config,
        phrase_banks: dict[str, list[str]] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config
        self.phrase_banks = phrase_banks or {}
        self.rng = rng or random.Random()

    def set_phrase_banks(self, banks: dict[str, list[str]]) -> None:
        self.phrase_banks = banks

    def random_phrase(self, bank: str) -> str:
        phrases = self.phrase_banks.get(bank) or []
        if not phrases:
            return f"[missing phrase bank: {bank}]"
        return self.rng.choice(phrases)

    def render(
        self,
        template: str,
        inputs: dict[str, Any] | None = None,
        extras: dict[str, Any] | None = None,
    ) -> str:
        inputs = inputs or {}
        extras = extras or {}

        def replace(match: re.Match[str]) -> str:
            return self._eval(match.group(1).strip(), inputs, extras)

        # Multiple passes so phrase-bank picks can themselves contain tokens.
        out = template
        for _ in range(6):
            nxt = _TOKEN_RE.sub(replace, out)
            if nxt == out:
                break
            out = nxt
        return out

    def _eval(self, expr: str, inputs: dict[str, Any], extras: dict[str, Any]) -> str:
        if expr.startswith("urlencode:"):
            inner = expr.split(":", 1)[1].strip()
            return quote(self._eval(inner, inputs, extras), safe="")

        if expr.startswith("config."):
            parts = expr.split(".", 2)
            if len(parts) == 3:
                return self.config.get(parts[1], parts[2], "")
            return ""

        if expr.startswith("random:"):
            return self.random_phrase(expr.split(":", 1)[1])

        if expr.startswith("input."):
            key = expr.split(".", 1)[1]
            val = inputs.get(key, "")
            return "" if val is None else str(val)

        if expr == "greeting":
            return get_time_greeting(self.rng)
        if expr == "weekend_wish":
            return (self.random_phrase("weekend") + "\n\n") if is_friday() else ""
        if expr == "date":
            now = datetime.now()  # %-m and friends are glibc-only, so no strftime here
            return f"{now.month}/{now.day}/{now.year} {now.hour % 12 or 12}:{now:%M %p}"
        if expr == "iso_date":
            return datetime.now().strftime("%Y-%m-%d")
        if expr == "mdy_date":
            return datetime.now().strftime("%m/%d/%Y")
        if expr == "user_name":
            return self.config.get_user_name()
        if expr == "first_name":
            return self.config.get_first_name()
        if expr == "offline_threshold":
            return str(self.config.offline_threshold())
        if expr in extras:
            return str(extras[expr])
        return f"{{{{{expr}}}}}"
