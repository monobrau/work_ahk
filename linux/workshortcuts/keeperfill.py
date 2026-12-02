"""Keeper Native App Filler parsing and window matching.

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
    kind: str  # text, key, combo ("ctrl+alt+home"), delay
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


_TOTP_TYPES = frozenset({"onetimecode", "otp", "totp"})
_TOTP_LABELS = frozenset(
    {
        "totp",
        "mfa",
        "2fa",
        "otp",
        "tfa",
        "one-time code",
        "one time code",
        "one-time password",
        "two-factor code",
        "two factor code",
        "two-factor",
        "authenticator",
        "authenticator key",
        "mfa token",
        "mfa secret",
    }
)


def _secret_text(value: object) -> str:
    """A secret stored as a string, a one-item list, or a small object with a secret in it."""
    if isinstance(value, list):
        for item in value:
            text = _secret_text(item)
            if text:
                return text
        return ""
    if isinstance(value, dict):
        for key in ("secret", "uri", "otpauth", "data", "value", "token"):
            if key in value:
                text = _secret_text(value[key])
                if text:
                    return text
        return ""
    return _scalar(value)


def _looks_like_totp(value: str) -> bool:
    text = value.strip()
    if text.lower().startswith("otpauth://"):
        return True
    cleaned = re.sub(r"[\s-]+", "", text)
    return len(cleaned) >= 16 and bool(re.fullmatch(r"[A-Za-z2-7=]+", cleaned))


def _typed_totp(fields: list) -> str:
    for field in fields:
        if not isinstance(field, dict):
            continue
        kind = str(field.get("type") or field.get("field_type") or "").casefold()
        if kind not in _TOTP_TYPES:
            continue
        text = _secret_text(field.get("value") if "value" in field else field.get("data"))
        if text:
            return text
    return ""


def _labeled_totp(fields: list) -> str:
    """A custom text field whose name is the token, when Keeper did not give it a TOTP type."""
    for field in fields:
        if not isinstance(field, dict):
            continue
        label = str(field.get("label") or field.get("name") or field.get("field_title") or "")
        if label.strip().casefold() not in _TOTP_LABELS:
            continue
        text = _secret_text(field.get("value") if "value" in field else field.get("data"))
        if _looks_like_totp(text):
            return text
    return ""


def _legacy_labeled_totp(legacy: object) -> str:
    if not isinstance(legacy, dict):
        return ""
    return _labeled_totp([{"name": key, "value": value} for key, value in legacy.items()])


def _extra_totp(extra: object) -> str:
    """Older Keeper records keep the token in `extra`, not in the record fields."""
    if not isinstance(extra, dict):
        return ""
    fields = [field for field in (extra.get("fields") or []) if isinstance(field, dict)]
    return _typed_totp(fields) or _secret_text(extra.get("totp")) or _labeled_totp(fields)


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
    login: str = ""  # the username, shown next to the title in results


def search_tokens(query: str) -> list[str]:
    return [part.casefold() for part in query.split() if part.strip()]


# Accounts listed first. A result whose username contains one of these is listed first.
_PREFERRED_LOGINS = ("rrc", "rrcadmin", "riverrun", "river-run", "rradmin")


def preferred_login(login: str) -> bool:
    """True when the username contains one of the preferred account names."""
    folded = login.casefold()
    return any(part in folded for part in _PREFERRED_LOGINS)


_WEBSITE_SCHEME = re.compile(r"^\s*https?://", re.IGNORECASE)


def website_address(url: str) -> str:
    """Address to type or paste. A leading http:// or https:// is left off."""
    return _WEBSITE_SCHEME.sub("", url or "", count=1).strip()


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
        "login": _field_value([f for f in (data.get("fields") or []) if isinstance(f, dict)], "login")
        or _scalar(data.get("login"))
        or _scalar(data.get("secret1")),  # old v2 records keep the login here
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
            _typed_totp(fields)
            or _typed_totp(custom)
            or _extra_totp(data.get("extra"))
            or _scalar(data.get("totp"))
            or _labeled_totp(fields + custom)
            or _legacy_labeled_totp(data.get("custom_fields"))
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


def entry_from_row(row: dict) -> FillerEntry:
    return FillerEntry(
        uid=str(row.get("uid") or ""),
        record_title=str(row.get("title") or ""),
        application_title=str(row.get("applicationTitle") or ""),
        macro_sequence=str(row.get("macroSequence") or ""),
        content_filter=str(row.get("contentFilter") or ""),
    )
