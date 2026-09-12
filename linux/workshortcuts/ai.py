"""Claude API integration via anthropic SDK; API key stored in OS keyring."""

from __future__ import annotations

import logging
from typing import Any

import keyring

log = logging.getLogger(__name__)

SERVICE_NAME = "workshortcuts"
USERNAME = "anthropic_api_key"
DEFAULT_MODEL = "claude-sonnet-4-5-20250929"


def has_api_key() -> bool:
    return bool(get_api_key())


def get_api_key() -> str | None:
    try:
        return keyring.get_password(SERVICE_NAME, USERNAME)
    except Exception:
        log.exception("Failed to read API key from keyring")
        return None


def set_api_key(api_key: str) -> None:
    keyring.set_password(SERVICE_NAME, USERNAME, api_key)


def clear_api_key() -> None:
    try:
        keyring.delete_password(SERVICE_NAME, USERNAME)
    except keyring.errors.PasswordDeleteError:
        pass


def test_api_key(api_key: str | None = None, timeout_s: float = 15.0) -> dict[str, Any]:
    key = api_key or get_api_key()
    if not key:
        return {"ok": False, "error": "No API key configured"}
    try:
        import anthropic

        client = anthropic.Anthropic(api_key=key, timeout=timeout_s)
        msg = client.messages.create(
            model=DEFAULT_MODEL,
            max_tokens=32,
            messages=[{"role": "user", "content": "Reply with exactly: ok"}],
        )
        text = "".join(block.text for block in msg.content if getattr(block, "type", None) == "text")
        return {"ok": True, "response": text.strip()}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def generate(
    system: str,
    user: str,
    *,
    timeout_s: float = 8.0,
    model: str = DEFAULT_MODEL,
    max_tokens: int = 1024,
) -> str | None:
    """Return generated text, or None on failure/timeout/missing key."""
    key = get_api_key()
    if not key:
        log.warning("AI requested but no API key in keyring")
        return None
    try:
        import anthropic

        client = anthropic.Anthropic(api_key=key, timeout=timeout_s)
        msg = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=system or "You are a helpful assistant.",
            messages=[{"role": "user", "content": user}],
        )
        parts = [block.text for block in msg.content if getattr(block, "type", None) == "text"]
        text = "".join(parts).strip()
        return text or None
    except Exception:
        log.exception("Claude API call failed")
        return None
