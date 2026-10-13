"""Hotstrings written as AutoHotkey code (main.ahk, lib/*.ahk).

They run on Windows only and are not in the shared hotstring list, so the config GUI shows them
read-only and warns when a shared trigger would clash with one.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .paths import REPO_ROOT

_HOTSTRING = re.compile(r"^\s*:([^:\s]*):(:?[^:\s]+)::")


def builtin_hotstrings(root: Path = REPO_ROOT) -> list[dict[str, Any]]:
    files = [root / "main.ahk", *sorted((root / "lib").glob("*.ahk"))]
    found: list[dict[str, Any]] = []
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8-sig").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            match = _HOTSTRING.match(line)
            if not match:
                continue
            above = lines[number - 2].strip() if number > 1 else ""
            found.append({
                "trigger": match.group(2),
                "file": path.relative_to(root).as_posix(),
                "line": number,
                "description": above.lstrip("; ").strip() if above.startswith(";") else "",
            })
    return found
