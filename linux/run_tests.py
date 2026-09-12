#!/usr/bin/env python3
"""Minimal test runner (no pytest required)."""

from __future__ import annotations

import importlib
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def main() -> int:
    failures = 0
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        mod_name = f"tests.{path.stem}"
        try:
            mod = importlib.import_module(mod_name)
        except Exception:
            print(f"IMPORT FAIL {path.name}")
            traceback.print_exc()
            failures += 1
            continue
        for name in sorted(dir(mod)):
            if not name.startswith("test_"):
                continue
            fn = getattr(mod, name)
            if not callable(fn):
                continue
            try:
                fn()
                print(f"PASS {path.name}::{name}")
            except Exception:
                print(f"FAIL {path.name}::{name}")
                traceback.print_exc()
                failures += 1
    print("---")
    print("OK" if failures == 0 else f"{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
