#!/usr/bin/env bash
# Creates config.ini from config.ini.example, asking for your name and emails.
# An existing config.ini is left alone.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/workshortcuts"
CONFIG="$CONFIG_DIR/config.ini"
mkdir -p "$CONFIG_DIR"

if [[ -f "$CONFIG" ]]; then
  echo "Keeping the existing $CONFIG"
  exit 0
fi
if [[ -f "$REPO/config.ini" ]]; then
  cp "$REPO/config.ini" "$CONFIG"
  echo "Copied settings to $CONFIG"
  exit 0
fi
cp "$REPO/config.ini.example" "$CONFIG"
if [[ ! -t 0 ]]; then
  echo "Created $CONFIG from the example. Put your name and emails in it, then run the installer again."
  exit 0
fi

read -rp "Your full name: " full_name
read -rp "Your work email: " work_email
read -rp "Keeper sign-in email [$work_email]: " keeper_email
FULL_NAME="$full_name" WORK_EMAIL="$work_email" KEEPER_EMAIL="${keeper_email:-$work_email}" \
  python3 - "$CONFIG" <<'PY'
import os
import sys

path = sys.argv[1]
full = os.environ["FULL_NAME"].strip()
values = {
    ("User", "full_name"): full,
    ("User", "first_name"): full.split()[0] if full else "",
    ("Emails", "personal_riverrun"): os.environ["WORK_EMAIL"].strip(),
    ("Keeper", "email"): os.environ["KEEPER_EMAIL"].strip(),
}
lines, section = [], ""
with open(path, encoding="utf-8") as fh:
    for line in fh:
        text = line.strip()
        if text.startswith("[") and text.endswith("]"):
            section = text[1:-1]
        elif "=" in text and not text.startswith(";"):
            key = text.split("=", 1)[0].strip()
            if values.get((section, key)):
                line = f"{key}={values[(section, key)]}\n"
        lines.append(line)
with open(path, "w", encoding="utf-8") as fh:
    fh.writelines(lines)
PY
echo "Saved $CONFIG. Change the other emails and URLs later in the Config tab of http://127.0.0.1:17865/"
