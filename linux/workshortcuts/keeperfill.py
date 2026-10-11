"""Keeper Native App Filler parsing and keystroke macros.

Secrets stay on the record object. ``VaultRecord.__repr__`` omits them, and
callers must not log field values.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
import urllib.parse
from dataclasses import dataclass

DEFAULT_MACRO = "{USERNAME}{TAB}{PASSWORD}{ENTER}"
_MAX_DELAY_S = 30.0
_TOKEN = re.compile(r"\{([^{}]+)\}")

_KEYS = {
    "ENTER": "enter",
    "TAB": "tab",
    "SPACE": "space",
    "UP": "up",
    "DOWN": "down",
    "LEFT": "left",
    "RIGHT": "right",
}


@dataclass(frozen=True)
class AppFiller:
    application_title: str
    macro_sequence: str
    content_filter: str


@dataclass(frozen=True)
class FillerEntry:
    uid: str
    record_title: str
    application_title: str
    macro_sequence: str
    content_filter: str


@dataclass(frozen=True)
class WindowInfo:
    caption: str = ""
    resource_class: str = ""
    resource_name: str = ""
    desktop_file: str = ""
    pid: int = 0

    def match_fields(self) -> tuple[str, ...]:
        return (
            self.caption,
            self.resource_class,
            self.resource_name,
            self.desktop_file,
        )


@dataclass(frozen=True)
class Step:
    kind: str  # text, key, delay
    text: str = ""
    seconds: float = 0.0


@dataclass
class VaultRecord:
    uid: str
    title: str
    login: str
    password: str
    url: str
    totp: str
    fields: dict[str, str]
    fillers: list[AppFiller]
    notes: str = ""

    def __repr__(self) -> str:
        return (
            f"VaultRecord(uid={self.uid!r}, title={self.title!r}, "
            f"fillers={len(self.fillers)})"
        )

    def field(self, name: str) -> str:
        wanted = name.strip().casefold()
        if not wanted:
            return ""
        aliases = {
            "username": self.login,
            "login": self.login,
            "password": self.password,
            "url": self.url,
            "website": self.url,
            "totp": self.current_totp(),
        }
        if wanted in aliases:
            return aliases[wanted]
        for label, value in self.fields.items():
            if label.casefold() == wanted:
                return value
        return ""

    def current_totp(self, now: float | None = None) -> str:
        if not self.totp:
            return ""
        return totp_code(self.totp, now=now)


def totp_code(secret: str, now: float | None = None, digits: int = 6, period: int = 30) -> str:
    """Generate a TOTP code. ``secret`` may be base32 or an otpauth URI."""
    raw_secret = secret.strip()
    if raw_secret.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(raw_secret)
        query = urllib.parse.parse_qs(parsed.query)
        raw_secret = (query.get("secret") or [""])[0]
        if query.get("digits"):
            digits = int(query["digits"][0])
        if query.get("period"):
            period = int(query["period"][0])
    cleaned = re.sub(r"\s+", "", raw_secret).upper()
    if not cleaned:
        raise ValueError("empty TOTP secret")
    pad = "=" * ((8 - len(cleaned) % 8) % 8)
    key = base64.b32decode(cleaned + pad, casefold=True)
    if period <= 0:
        raise ValueError("invalid TOTP period")
    if digits <= 0 or digits > 10:
        raise ValueError("invalid TOTP digits")
    counter = int((time.time() if now is None else now) // period)
    digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def _as_list(value: object) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _scalar(value: object) -> str:
    if isinstance(value, list):
        value = value[0] if value else ""
    if value is None or isinstance(value, (dict, list)):
        return ""
    return str(value)


def _field_value(fields: list, type_name: str) -> str:
    for field in fields:
        if isinstance(field, dict) and field.get("type") == type_name:
            text = _scalar(field.get("value"))
            if text:
                return text
    return ""


def iter_app_fillers(data: dict) -> list[AppFiller]:
    found: list[AppFiller] = []
    groups = list(data.get("fields") or []) + list(data.get("custom") or [])
    for field in groups:
        if not isinstance(field, dict) or field.get("type") != "appFiller":
            continue
        for item in _as_list(field.get("value")):
            if not isinstance(item, dict):
                continue
            found.append(
                AppFiller(
                    application_title=str(item.get("applicationTitle") or ""),
                    macro_sequence=str(item.get("macroSequence") or ""),
                    content_filter=str(item.get("contentFilter") or ""),
                )
            )
    return found


_SECRET_FIELD_TYPES = frozenset(
    {
        "password",
        "secret",
        "oneTimeCode",
        "otp",
        "pinCode",
        "privateKey",
        "paymentCard",
        "bankAccount",
        "cardRef",
        "securityQuestion",
    }
)
_SKIP_KEYS = frozenset({"macroSequence", "password", "privateKey", "secret"})


@dataclass(frozen=True)
class SearchDoc:
    uid: str
    title: str
    text: str
    folder: str = ""  # "Client › Sub folder"; the first part is the client


def search_tokens(query: str) -> list[str]:
    return [part.casefold() for part in query.split() if part.strip()]


def matches_all_terms(text: str, query: str) -> bool:
    """Every word must appear somewhere, in any order. Each word is a partial match."""
    tokens = search_tokens(query)
    if not tokens:
        return False
    folded = text.casefold()
    return all(token in folded for token in tokens)


def record_search_text(data: dict, folder: str = "") -> str:
    """Text that vault search may match. Password and other secret values are omitted."""
    parts: list[str] = []

    def add(value: object, field_type: str = "") -> None:
        if field_type in _SECRET_FIELD_TYPES:
            return
        if isinstance(value, str):
            if value:
                parts.append(value)
        elif isinstance(value, list):
            for item in value:
                add(item, field_type)
        elif isinstance(value, dict):
            for key, item in value.items():
                if str(key) in _SKIP_KEYS:
                    continue
                add(item, field_type or str(key))

    add(str(data.get("title") or ""))
    add(str(data.get("notes") or ""), "notes")
    add(str(data.get("type") or ""))
    for group in ("fields", "custom"):
        for field in data.get(group) or []:
            if not isinstance(field, dict):
                continue
            field_type = str(field.get("type") or "")
            add(str(field.get("label") or ""), "label")
            add(field.get("value"), field_type)
    if folder:
        parts.append(folder)
    return " ".join(parts)


def search_index_row(uid: str, data: dict, folders: list[str] | None = None) -> dict[str, str]:
    """`folders` are full folder paths ("Client › Sub"); the first is shown, all are searchable."""
    folders = folders or []
    return {
        "uid": uid,
        "title": str(data.get("title") or ""),
        "folder": folders[0] if folders else "",
        "text": record_search_text(data, " ".join(folders)),
    }


def filler_index_rows(uid: str, data: dict) -> list[dict[str, str]]:
    """Non-secret index rows. Skips fillers that have no application title."""
    title = str(data.get("title") or "")
    rows: list[dict[str, str]] = []
    for filler in iter_app_fillers(data):
        if not filler.application_title.strip():
            continue
        rows.append(
            {
                "uid": uid,
                "title": title,
                "applicationTitle": filler.application_title,
                "macroSequence": filler.macro_sequence,
                "contentFilter": filler.content_filter,
            }
        )
    return rows


def parse_record(data: dict) -> VaultRecord:
    fields = [f for f in (data.get("fields") or []) if isinstance(f, dict)]
    custom = [f for f in (data.get("custom") or []) if isinstance(f, dict)]
    labeled: dict[str, str] = {}
    for field in fields + custom:
        label = str(field.get("label") or "").strip()
        if not label or field.get("type") == "appFiller":
            continue
        labeled[label] = _scalar(field.get("value"))
    legacy = data.get("custom_fields")
    if isinstance(legacy, dict):
        for key, value in legacy.items():
            labeled.setdefault(str(key), _scalar(value))
    return VaultRecord(
        uid=str(data.get("record_uid") or data.get("uid") or ""),
        title=str(data.get("title") or ""),
        login=_field_value(fields, "login") or _scalar(data.get("login")),
        password=_field_value(fields, "password") or _scalar(data.get("password")),
        url=_field_value(fields, "url") or _scalar(data.get("login_url")),
        totp=(
            _field_value(fields, "oneTimeCode")
            or _field_value(fields, "otp")
            or _scalar(data.get("totp"))
        ),
        fields=labeled,
        fillers=iter_app_fillers(data),
        notes=str(data.get("notes") or ""),
    )


def split_titles(application_title: str) -> list[str]:
    return [part.strip() for part in application_title.split(",") if part.strip()]


def pattern_matches(window: WindowInfo, pattern: str) -> bool:
    needle = pattern.strip().casefold()
    if not needle:
        return False
    return any(needle in (hay or "").casefold() for hay in window.match_fields())


def match_fillers(window: WindowInfo, entries: list[FillerEntry]) -> list[FillerEntry]:
    """Return the longest title matches. Ties stay in the list for the user to pick."""
    scored: list[tuple[int, FillerEntry]] = []
    for entry in entries:
        best = 0
        for pattern in split_titles(entry.application_title):
            if pattern_matches(window, pattern):
                best = max(best, len(pattern.strip()))
        if best:
            scored.append((best, entry))
    if not scored:
        return []
    top = max(score for score, _entry in scored)
    return [entry for score, entry in scored if score == top]


def macro_for(record: VaultRecord, window: WindowInfo, default: str) -> str:
    matched = [
        filler.macro_sequence
        for filler in record.fillers
        if filler.macro_sequence
        and any(pattern_matches(window, pattern) for pattern in split_titles(filler.application_title))
    ]
    if matched:
        return matched[0]
    sequences = [filler.macro_sequence for filler in record.fillers if filler.macro_sequence]
    if len(sequences) == 1:
        return sequences[0]
    return default or DEFAULT_MACRO


def _delay_seconds(raw: str) -> float | None:
    try:
        seconds = float(raw.strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, _MAX_DELAY_S)


def compile_macro(sequence: str, record: VaultRecord) -> list[Step]:
    steps: list[Step] = []
    pos = 0
    for match in _TOKEN.finditer(sequence or ""):
        if match.start() > pos:
            steps.append(Step("text", sequence[pos : match.start()]))
        body = match.group(1).strip()
        name, sep, arg = body.partition(":")
        key = name.strip().upper()
        if sep and key == "DELAY":
            seconds = _delay_seconds(arg)
            if seconds is None:
                steps.append(Step("text", match.group(0)))
            else:
                steps.append(Step("delay", seconds=seconds))
        elif sep and key == "TEXT":
            steps.append(Step("text", arg))
        elif sep and key == "FIELD":
            steps.append(Step("text", record.field(arg)))
        elif not sep and key in _KEYS:
            steps.append(Step("key", _KEYS[key]))
        elif not sep and key == "USERNAME":
            steps.append(Step("text", record.login))
        elif not sep and key == "PASSWORD":
            steps.append(Step("text", record.password))
        elif not sep and key == "TOTP":
            steps.append(Step("text", record.current_totp()))
        elif not sep and key == "URL":
            steps.append(Step("text", record.url))
        else:
            steps.append(Step("text", match.group(0)))
        pos = match.end()
    if sequence and pos < len(sequence):
        steps.append(Step("text", sequence[pos:]))
    return _coalesce(steps)


def _coalesce(steps: list[Step]) -> list[Step]:
    merged: list[Step] = []
    for step in steps:
        if step.kind == "text" and not step.text:
            continue
        if merged and step.kind == "text" and merged[-1].kind == "text":
            merged[-1] = Step("text", merged[-1].text + step.text)
            continue
        merged.append(step)
    return merged


def entry_from_row(row: dict) -> FillerEntry:
    return FillerEntry(
        uid=str(row.get("uid") or ""),
        record_title=str(row.get("title") or ""),
        application_title=str(row.get("applicationTitle") or ""),
        macro_sequence=str(row.get("macroSequence") or ""),
        content_filter=str(row.get("contentFilter") or ""),
    )
