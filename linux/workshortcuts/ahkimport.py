"""Turn a pasted AutoHotkey v1 or v2 script into the shared hotstring and hotkey lists.

The trigger character in front of an abbreviation (`:` here, or whatever that script uses)
is ignored when deciding that two hotstrings are the same. `@iso` and `ntpconfig` do not
use that prefix, so they are compared as written.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


_MODS = {"^": "ctrl", "!": "alt", "+": "shift", "#": "meta"}
_MOD_ORDER = {"ctrl": 0, "alt": 1, "shift": 2, "meta": 3}
_KEY_NAMES = {
    "space": "space",
    "tab": "tab",
    "enter": "enter",
    "return": "enter",
    "esc": "esc",
    "escape": "esc",
    "bs": "backspace",
    "backspace": "backspace",
    "del": "delete",
    "delete": "delete",
    "ins": "insert",
    "insert": "insert",
    "up": "up",
    "down": "down",
    "left": "left",
    "right": "right",
    "home": "home",
    "end": "end",
    "pgup": "pageup",
    "pgdn": "pagedown",
    "f1": "f1",
    "f2": "f2",
    "f3": "f3",
    "f4": "f4",
    "f5": "f5",
    "f6": "f6",
    "f7": "f7",
    "f8": "f8",
    "f9": "f9",
    "f10": "f10",
    "f11": "f11",
    "f12": "f12",
}
_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "s": " ",
    ";": ";",
    ":": ":",
    "`": "`",
    '"': '"',
    "'": "'",
}
_SEND = re.compile(r"(?i)^Send(?:Text|Input|Play|Event)?\b")
_HOTSTRING_CALL = re.compile(r"(?i)^Hotstring\s*\(")
_HOTKEY_CALL = re.compile(r"(?i)^Hotkey\s*\(")


@dataclass
class ParsedScript:
    symbol: str
    hotstrings: list[dict[str, Any]] = field(default_factory=list)
    hotkeys: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)


def parse_script(text: str) -> ParsedScript:
    """Extract text hotstrings and text-sending hotkeys. AutoHotkey code is reported, not copied."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    raw_hs: list[tuple[str, str, str]] = []
    raw_hk: list[tuple[str, str, str]] = []
    skipped: list[dict[str, str]] = []
    comment = ""
    i = 0
    while i < len(lines):
        code, note = _split_comment(lines[i])
        stripped = code.strip()
        if not stripped:
            if note:
                comment = note
            i += 1
            continue
        if stripped.startswith("#"):
            i += 1
            continue

        call = _function_call(stripped)
        if call and call[0] == "hotstring":
            abbr, repl = call[1], call[2]
            if not abbr or repl is None:
                skipped.append({"kind": "hotstring", "source": abbr or stripped, "reason": "runs AutoHotkey code"})
            else:
                raw_hs.append((abbr, repl, comment))
            comment = ""
            i += 1
            continue
        if call and call[0] == "hotkey":
            combo, repl = call[1], call[2]
            if repl is None:
                skipped.append({"kind": "hotkey", "source": combo or stripped, "reason": "runs AutoHotkey code"})
            elif combo:
                raw_hk.append((combo, repl, comment))
            comment = ""
            i += 1
            continue

        hs = _split_hotstring(stripped)
        if hs:
            abbr, repl = hs
            if repl == "" or repl == "{":
                block, i = _read_body(lines, i, repl)
                text_out = _continuation(block)
                if text_out is None:
                    text_out = _text_from_statements(block)
                if text_out is None:
                    skipped.append({"kind": "hotstring", "source": abbr, "reason": "runs AutoHotkey code"})
                else:
                    raw_hs.append((abbr, text_out, comment))
            else:
                raw_hs.append((abbr, _unescape(repl.strip()), comment))
            comment = ""
            i += 1
            continue

        hk = _split_hotkey(stripped)
        if hk:
            combo, repl = hk
            if repl == "" or repl == "{":
                block, i = _read_body(lines, i, repl)
                text_out = _text_from_statements(block)
            else:
                text_out = _parse_send(repl.strip())
            if not text_out:
                skipped.append({"kind": "hotkey", "source": combo, "reason": "runs AutoHotkey code"})
            else:
                raw_hk.append((combo, text_out, comment))
            comment = ""
            i += 1
            continue

        comment = ""
        i += 1

    symbol = _trigger_symbol([abbr for abbr, _, _ in raw_hs])
    hotstrings = _build_hotstrings(raw_hs, symbol)
    hotkeys = _build_hotkeys(raw_hk, skipped)
    return ParsedScript(symbol=symbol, hotstrings=hotstrings, hotkeys=hotkeys, skipped=skipped)


def same_trigger(left: str, right: str, ignore: set[str]) -> bool:
    """True when both abbreviations match once a leading trigger character is dropped.

    `:sa` and `sa` are the same, and so are `:sa` and `;sa` when `;` is the other script's
    trigger character. `@iso` is only stripped when `@` is that character.
    """
    return _identity(left, ignore) == _identity(right, ignore)


def apply_import(
    text: str,
    hotstrings: list[dict[str, Any]],
    hotkeys: list[dict[str, Any]],
    mode: str,
) -> dict[str, Any]:
    """Preview, add the ones that are not already there, or replace a list the paste actually contains."""
    if mode not in {"preview", "add", "replace"}:
        raise ValueError("mode must be preview, add, or replace")
    parsed = parse_script(text)
    ignore = {":", parsed.symbol}
    skipped = list(parsed.skipped)
    chosen_hs: list[dict[str, Any]] = []
    seen_hs: list[str] = []
    for rule in parsed.hotstrings:
        trigger = str(rule.get("trigger") or "")
        if any(same_trigger(trigger, earlier, ignore) for earlier in seen_hs):
            skipped.append({"kind": "hotstring", "source": trigger, "reason": "repeated in the pasted script"})
            continue
        seen_hs.append(trigger)
        chosen_hs.append(rule)

    chosen_hk: list[dict[str, Any]] = []
    seen_hk: list[str] = []
    for rule in parsed.hotkeys:
        combo = str(rule.get("combo") or "")
        if combo in seen_hk:
            skipped.append({"kind": "hotkey", "source": combo, "reason": "repeated in the pasted script"})
            continue
        seen_hk.append(combo)
        chosen_hk.append(rule)

    replace_hs = mode == "replace" and bool(chosen_hs)
    replace_hk = mode == "replace" and bool(chosen_hk)
    if replace_hs:
        next_hs = list(chosen_hs)
        added_hs = [str(r["trigger"]) for r in chosen_hs]
    else:
        next_hs = [dict(r) for r in hotstrings]
        added_hs = []
    if replace_hk:
        next_hk = list(chosen_hk)
        added_hk = [str(r["combo"]) for r in chosen_hk]
    else:
        next_hk = [dict(r) for r in hotkeys]
        added_hk = []

    if mode != "replace":
        have_hs = [str(r.get("trigger") or "") for r in next_hs]
        have_hk = {_norm_combo(str(r.get("combo") or "")) for r in next_hk}
        for rule in chosen_hs:
            trigger = str(rule["trigger"])
            if any(same_trigger(trigger, earlier, ignore) for earlier in have_hs):
                skipped.append({"kind": "hotstring", "source": trigger, "reason": "already in the list"})
                continue
            next_hs.append(rule)
            have_hs.append(trigger)
            added_hs.append(trigger)
        for rule in chosen_hk:
            combo = str(rule["combo"])
            if _norm_combo(combo) in have_hk:
                skipped.append({"kind": "hotkey", "source": combo, "reason": "already in the list"})
                continue
            next_hk.append(rule)
            have_hk.add(_norm_combo(combo))
            added_hk.append(combo)

    used: set[str] = set()
    if not replace_hs:
        used.update(str(r.get("id") or "") for r in hotstrings)
    if not replace_hk:
        used.update(str(r.get("id") or "") for r in hotkeys)
    for rule in chosen_hs:
        if str(rule.get("trigger")) in added_hs:
            rule["id"] = _unique_id(str(rule["id"]), used)
            used.add(rule["id"])
    for rule in chosen_hk:
        if str(rule.get("combo")) in added_hk:
            rule["id"] = _unique_id(str(rule["id"]), used)
            used.add(rule["id"])

    return {
        "symbol": parsed.symbol,
        "mode": mode,
        "hotstrings": next_hs,
        "hotkeys": next_hk,
        "added_hotstrings": added_hs,
        "added_hotkeys": added_hk,
        "replaced_hotstrings": replace_hs,
        "replaced_hotkeys": replace_hk,
        "skipped": skipped,
    }


def _trigger_symbol(abbreviations: list[str]) -> str:
    counts: dict[str, int] = {}
    for abbr in abbreviations:
        if len(abbr) >= 2 and not abbr[0].isalnum():
            counts[abbr[0]] = counts.get(abbr[0], 0) + 1
    if not counts:
        return ":"
    best = max(counts.values())
    # One hotstring that starts with punctuation is the whole trigger (@iso), not a prefix.
    if best < 2 and ":" not in counts:
        return ":"
    winners = [char for char, count in counts.items() if count == best]
    return ":" if ":" in winners else winners[0]


def _identity(trigger: str, ignore: set[str]) -> str:
    if len(trigger) >= 2 and trigger[0] in ignore:
        return trigger[1:].casefold()
    return trigger.casefold()


def _canonical(abbr: str, symbol: str) -> str:
    if len(abbr) >= 2 and abbr[0] == symbol:
        return ":" + abbr[1:]
    return abbr


def _build_hotstrings(rows: list[tuple[str, str, str]], symbol: str) -> list[dict[str, Any]]:
    built = []
    for abbr, template, comment in rows:
        trigger = _canonical(abbr, symbol)
        built.append({
            "id": _slug(trigger),
            "trigger": trigger,
            "enabled": True,
            "category": "Imported",
            "type": "static",
            "description": comment or _short(template),
            "template": template,
            "output": "paste",
        })
    return built


def _build_hotkeys(rows: list[tuple[str, str, str]], skipped: list[dict[str, str]]) -> list[dict[str, Any]]:
    built = []
    for combo_raw, template, comment in rows:
        combo = _ahk_combo(combo_raw)
        if not combo:
            skipped.append({"kind": "hotkey", "source": combo_raw, "reason": "could not read the key"})
            continue
        built.append({
            "id": _slug(combo.replace("+", "_")),
            "combo": combo,
            "enabled": True,
            "description": comment or f"Types {_short(template)}",
            "action": "paste_text",
            "template": template,
        })
    return built


def _slug(text: str) -> str:
    body = text[1:] if text.startswith(":") else text
    slug = re.sub(r"[^A-Za-z0-9]+", "_", body).strip("_").lower()
    return (slug or "item")[:40]


def _unique_id(base: str, used: set[str]) -> str:
    base = _slug(base) or "item"
    candidate = base
    n = 2
    while candidate in used:
        candidate = f"{base}_{n}"
        n += 1
    return candidate


def _short(text: str) -> str:
    line = text.strip().split("\n", 1)[0]
    return line if len(line) <= 80 else line[:77] + "..."


def _split_comment(line: str) -> tuple[str, str]:
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "`" and i + 1 < len(line):
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            i += 1
            continue
        if ch == "`" and i + 1 < len(line):
            i += 2
            continue
        if ch == ";" and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip(), line[i + 1 :].strip()
        i += 1
    return line.rstrip(), ""


def _unescape(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        if text[i] == "`" and i + 1 < len(text):
            out.append(_ESCAPES.get(text[i + 1], text[i + 1]))
            i += 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _split_hotstring(line: str) -> tuple[str, str] | None:
    if not line.startswith(":"):
        return None
    if line.startswith("::"):
        abbr_at = 2
    else:
        colon = line.find(":", 1)
        if colon < 0:
            return None
        abbr_at = colon + 1
    sep = line.find("::", abbr_at)
    if sep < 0:
        return None
    abbr = line[abbr_at:sep]
    if not abbr:
        return None
    return abbr, line[sep + 2 :]


def _split_hotkey(line: str) -> tuple[str, str] | None:
    if line.startswith(":"):
        return None
    sep = line.find("::")
    if sep < 0:
        return None
    head, rest = line[:sep], line[sep + 2 :]
    if not head or any(ch.isspace() for ch in head):
        return None
    return head, rest


def _ahk_combo(raw: str) -> str:
    s = raw.strip()
    i = 0
    mods: list[str] = []
    while i < len(s) and s[i] in "^!+#<>*~":
        if s[i] in _MODS:
            mods.append(_MODS[s[i]])
        i += 1
    key = _ahk_key(s[i:])
    if not key:
        return ""
    ordered = sorted(dict.fromkeys(mods), key=lambda name: _MOD_ORDER[name])
    return "+".join(ordered + [key])


def _ahk_key(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if len(text) == 1:
        if text == "`":
            return "grave"
        if text == "/":
            return "slash"
        if text == "-":
            return "minus"
        if text == "=":
            return "equal"
        return text.lower()
    return _KEY_NAMES.get(text.lower(), "")


def _norm_combo(combo: str) -> str:
    parts = [part.strip().lower() for part in combo.split("+") if part.strip()]
    if not parts:
        return ""
    mods = sorted(parts[:-1], key=lambda name: _MOD_ORDER.get(name, 9))
    return "+".join(mods + [parts[-1]])


def _function_call(line: str) -> tuple[str, str, str | None] | None:
    kind = ""
    if _HOTSTRING_CALL.match(line):
        kind = "hotstring"
    elif _HOTKEY_CALL.match(line):
        kind = "hotkey"
    else:
        return None
    open_at = line.find("(")
    if open_at < 0:
        return None
    args = _split_args(line[open_at + 1 :])
    if not args:
        return None
    first = _unquote(args[0].strip())
    if first is None:
        return None
    if kind == "hotstring":
        abbr = _abbreviation(first)
        if len(args) < 2:
            return (kind, abbr, None)
        return (kind, abbr, _unquote(args[1].strip()))
    if len(args) < 2:
        return (kind, first, None)
    second = args[1].strip()
    quoted = _unquote(second)
    if quoted is not None:
        return (kind, first, None)
    return (kind, first, _parse_send(second) or _send_inside(second))


def _send_inside(text: str) -> str | None:
    matched = re.search(r"(?i)Send(?:Text|Input|Play|Event)?\b", text)
    if not matched:
        return None
    return _parse_send(text[matched.start() :].strip())


def _abbreviation(spec: str) -> str:
    """The abbreviation inside Hotstring(":options:abbrev")."""
    if spec.startswith("::"):
        return spec[2:]
    if spec.startswith(":"):
        parts = spec.split(":", 2)
        if len(parts) == 3:
            return parts[2]
    return spec


def _continuation(lines: list[str]) -> str | None:
    """The text of an AutoHotkey continuation section, the lines between ( and )."""
    texts: list[str] = []
    started = False
    for line in lines:
        stripped = line.strip()
        if not started:
            if not stripped:
                continue
            if stripped != "(":
                return None
            started = True
            continue
        if stripped == ")":
            return "\n".join(texts)
        texts.append(stripped)
    return None


def _split_args(text: str) -> list[str]:
    args: list[str] = []
    quote = ""
    depth = 0
    start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "`" and i + 1 < len(text):
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0 and ch == ")":
                args.append(text[start:i])
                break
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            args.append(text[start:i])
            start = i + 1
        i += 1
    return args


def _unquote(token: str) -> str | None:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return _unescape(token[1:-1])
    return None


def _read_body(lines: list[str], index: int, first: str) -> tuple[list[str], int]:
    """Lines that belong to a hotkey or hotstring whose replacement is a block or the following lines."""
    body: list[str] = []
    if first == "{":
        body.append("{")
    i = index + 1
    if first == "" and i < len(lines) and lines[i].strip() == "{":
        body.append("{")
        i += 1
    depth = body.count("{")
    if depth:
        while i < len(lines):
            body.append(lines[i])
            code, _ = _split_comment(lines[i])
            depth += code.count("{") - code.count("}")
            i += 1
            if depth <= 0:
                break
        return body, i - 1
    while i < len(lines):
        code, _ = _split_comment(lines[i])
        stripped = code.strip()
        if not stripped or stripped.lower() == "return":
            if stripped.lower() == "return":
                body.append(lines[i])
                i += 1
            break
        if stripped.startswith(("Hotstring", "Hotkey")) or (
            stripped.startswith((":", "#", "^", "!", "+")) and "::" in stripped
        ):
            break
        body.append(lines[i])
        i += 1
        if stripped == ")":
            break
    return body, i - 1


def _text_from_statements(lines: list[str]) -> str | None:
    statements = []
    for line in lines:
        code, _ = _split_comment(line)
        code = code.strip()
        if not code or code in {"{", "}"} or code.lower() == "return":
            continue
        statements.append(code)
    if len(statements) != 1:
        return None
    return _parse_send(statements[0])


def _parse_send(statement: str) -> str | None:
    matched = _SEND.match(statement.strip())
    if not matched:
        return None
    rest = statement.strip()[matched.end() :].strip()
    if rest.startswith("("):
        rest = rest[1:].strip()
        if rest.endswith(")"):
            rest = rest[:-1].strip()
    if rest[:1] in "\"'":
        return _unquote(rest if rest.endswith(rest[0]) else "")
    if rest.lower().startswith("{text}"):
        return rest[6:]
    if rest.startswith(","):
        return rest[1:].strip()
    return None
