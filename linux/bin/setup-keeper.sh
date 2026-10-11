#!/usr/bin/env bash
# First-run Keeper Fill setup: installs the Keeper packages, asks for your Keeper
# email, and signs in (browser, then approve on your phone). Safe to run again.
# Opens a setup window on a desktop session; --terminal does it in the terminal instead.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
cd "$ROOT"
exec python3 -m workshortcuts.keeper_setup setup "$@"
