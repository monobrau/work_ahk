"""Boundary-aware hotstring matcher (AHK-compatible, no '?' option)."""

from __future__ import annotations

import re
from dataclasses import dataclass


_ALNUM = re.compile(r"[0-9A-Za-z]")


@dataclass(frozen=True)
class MatchResult:
    trigger: str
    rule_id: str


class HotstringMatcher:
    """Match the longest qualifying trigger at the end of a keystroke buffer.

    AHK without the '?' option requires a non-alphanumeric character (or
    start-of-buffer) immediately before the *entire* trigger text.
    """

    def __init__(self, triggers: dict[str, str] | None = None) -> None:
        """triggers maps trigger text -> rule_id."""
        self._triggers: dict[str, str] = {}
        self._ordered: list[str] = []
        if triggers:
            self.set_triggers(triggers)

    def set_triggers(self, triggers: dict[str, str]) -> None:
        # Longest first so `:sched` wins over `:sec` / `:s` if both present.
        self._triggers = dict(triggers)
        self._ordered = sorted(self._triggers.keys(), key=len, reverse=True)

    def match(self, buffer: str) -> MatchResult | None:
        if not buffer or not self._ordered:
            return None
        for trigger in self._ordered:
            if not buffer.endswith(trigger):
                continue
            start = len(buffer) - len(trigger)
            if start > 0 and _ALNUM.match(buffer[start - 1]):
                continue
            return MatchResult(trigger=trigger, rule_id=self._triggers[trigger])
        return None

    def append_and_match(self, buffer: str, char: str, max_len: int = 64) -> tuple[str, MatchResult | None]:
        """Append one character, trim buffer, and attempt a match."""
        if len(char) != 1:
            return buffer, None
        new_buf = (buffer + char)[-max_len:]
        return new_buf, self.match(new_buf)
