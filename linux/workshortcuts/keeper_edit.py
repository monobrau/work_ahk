"""Check and apply edits to a Keeper record.

The panel sends only the fields the user changed. They are checked here before anything is
sent to Keeper, and again in the worker, which owns the vault session. Nothing in this
module talks to Keeper or logs values, and it does not import Commander unless it has to
build a field that a record does not have yet.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Callable

from .keeperfill import totp_code

_LIMITS = {"title": 300, "notes": 10000, "login": 1000, "password": 1000, "totp": 1000}
_NAMES = {
    "title": "The title",
    "notes": "The notes",
    "login": "The login",
    "password": "The password",
    "totp": "The two-factor secret",
}
EDITABLE_FIELDS = tuple(_LIMITS)

# Which typed-record field holds each value.
_TYPED_FIELD = {"login": "login", "password": "password", "totp": "oneTimeCode"}


class EditError(ValueError):
    """The edit is not acceptable. The message is safe to show the user."""


def clean_changes(raw: object, *, creating: bool = False) -> dict[str, str]:
    """Return the changes as plain, checked text. Raises ``EditError`` with a reason."""
    if not isinstance(raw, dict):
        raise EditError("No changes were sent")
    unknown = [key for key in raw if key not in _LIMITS]
    if unknown:
        raise EditError("Unknown field in the edit")
    changes: dict[str, str] = {}
    for key in EDITABLE_FIELDS:
        if key not in raw:
            continue
        value = raw[key]
        if not isinstance(value, str):
            raise EditError(f"{_NAMES[key]} must be text")
        if len(value) > _LIMITS[key]:
            raise EditError(f"{_NAMES[key]} is too long")
        if key != "notes" and ("\n" in value or "\r" in value):
            raise EditError(f"{_NAMES[key]} must be on one line")
        if key in ("title", "login"):
            value = value.strip()
        elif key == "totp":
            value = _check_totp(value)
        changes[key] = value
    if "title" in changes and not changes["title"]:
        raise EditError("The title cannot be empty")
    if creating and not changes.get("title"):
        raise EditError("A new record needs a title")
    if not changes:
        raise EditError("Nothing was changed")
    return changes


def _check_totp(value: str) -> str:
    """Empty (remove the token), an otpauth link, or a base32 secret without spaces."""
    text = value.strip()
    if not text:
        return ""
    if not text.lower().startswith("otpauth://"):
        text = re.sub(r"[\s-]", "", text).upper()
    try:
        totp_code(text)
    except Exception as exc:
        raise EditError("That is not a valid two-factor secret or otpauth link") from exc
    return text


def apply_changes(record: Any, changes: dict[str, str], new_field: Callable[[str, str], Any] | None = None) -> None:
    """Write ``changes`` into a Commander record, leaving every other field as it was.

    Works on typed records (a ``fields`` list) and legacy ones (plain attributes).
    ``new_field(type, value)`` builds a typed field the record does not have yet.
    """
    if "title" in changes:
        record.title = changes["title"]
    if "notes" in changes:
        record.notes = changes["notes"]
    totp = changes.get("totp")
    if totp and not totp.lower().startswith("otpauth://"):
        label = urllib.parse.quote(record.title or "Keeper", safe="")
        totp = f"otpauth://totp/{label}?secret={totp}"
    values = {"login": changes.get("login"), "password": changes.get("password"), "totp": totp}
    if hasattr(record, "fields"):
        for key, value in values.items():
            if value is not None:
                _set_typed(record, _TYPED_FIELD[key], value, new_field)
        return
    if values["login"] is not None:
        record.login = values["login"]
    if values["password"] is not None:
        record.password = values["password"]
    if values["totp"] is not None:
        record.totp = values["totp"]


def _set_typed(record: Any, type_name: str, value: str, new_field: Callable[[str, str], Any] | None) -> None:
    field = record.get_typed_field(type_name)
    if field is not None:
        field.value = [value] if value else []
        return
    if not value:
        return
    record.fields.append((new_field or _commander_field)(type_name, value))


def _commander_field(type_name: str, value: str) -> Any:
    from keepercommander.vault import TypedField

    return TypedField.new_field(type_name, value)
