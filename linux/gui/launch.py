#!/usr/bin/env python3
"""Launch the local config GUI and open it in the browser."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

LINUX_ROOT = Path(__file__).resolve().parent.parent
if str(LINUX_ROOT) not in sys.path:
    sys.path.insert(0, str(LINUX_ROOT))

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 17865  # not 80, 8080 or 8765: other tools may hold those


def _keep_stdio() -> None:
    """pythonw has no console, so both streams are None and the first print would kill the process."""
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = sys.stderr


def main(argv: list[str] | None = None) -> int:
    _keep_stdio()
    parser = argparse.ArgumentParser(description="Work Shortcuts config GUI")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    url = f"http://{args.host}:{args.port}/"

    if not args.no_browser:
        def open_later() -> None:
            time.sleep(0.6)
            webbrowser.open(url)

        threading.Thread(target=open_later, daemon=True).start()

    print(f"Work Shortcuts GUI: {url}")
    print("Press Ctrl+C to stop.")

    import uvicorn

    uvicorn.run(
        "gui.server:app",
        host=args.host,
        port=args.port,
        reload=False,
        app_dir=str(LINUX_ROOT),
        # Under pythonw there is no stdout, and uvicorn's default log formatter needs one.
        log_config=uvicorn.config.LOGGING_CONFIG if sys.stdout else None,
    )
    return 0


if __name__ == "__main__":
    # Ensure imports resolve when launched as a script.
    os.chdir(LINUX_ROOT)
    raise SystemExit(main())
