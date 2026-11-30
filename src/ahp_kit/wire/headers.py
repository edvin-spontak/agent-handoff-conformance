"""Syntax rules for the AHP v1 handoff request headers (section 8.2).

These functions check syntax only. Whether the authenticated caller may assert
a client ID or origin is the receiver's job (sections 6 and 13.2).
"""

from __future__ import annotations

import re

from .limits import THREAD_ID_MAX_CHARS
from .urls import Origin, URLRuleError, parse_origin

THREAD_ID_HEADER = "Handoff-Thread-Id"
CLIENT_ID_HEADER = "Handoff-Client-Id"
CLIENT_ORIGIN_HEADER = "Handoff-Client-Origin"
IDEMPOTENCY_KEY_HEADER = "Idempotency-Key"

_CLIENT_ID_RE = re.compile(r"[A-Za-z0-9._\-]{1,128}")
_VISIBLE_ASCII_RE = re.compile(r"[\x21-\x7e]+")
_UUID_RE = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)


class HeaderError(ValueError):
    """A handoff header is missing or has invalid syntax. Messages never echo the value."""

    def __init__(self, header: str, reason: str) -> None:
        super().__init__(f"{header}: {reason}")
        self.header = header
        self.reason = reason


def validate_client_id(value: str) -> str:
    """8.2: 1 to 128 characters from ASCII letters, digits, '.', '_' and '-'."""
    if not _CLIENT_ID_RE.fullmatch(value):
        raise HeaderError(
            CLIENT_ID_HEADER,
            "must be 1 to 128 characters from ASCII letters, digits, '.', '_' and '-'",
        )
    return value


def validate_thread_id(value: str, *, max_chars: int = THREAD_ID_MAX_CHARS) -> str:
    """8.2: 1 to 255 visible ASCII characters, no whitespace or control characters.

    ``max_chars`` is only raised by a receiver that deliberately accepts more
    than the specification requires (section 2).
    """
    if not _VISIBLE_ASCII_RE.fullmatch(value) or len(value) > max_chars:
        raise HeaderError(
            THREAD_ID_HEADER,
            "must be 1 to 255 visible ASCII characters without whitespace or control characters",
        )
    return value


def parse_idempotency_key(value: str, *, require_lowercase: bool = False) -> str:
    """8.2: a canonical textual UUID, bare (no quotes, braces or urn: prefix).

    Returns the key in lowercase. RFC 9562 section 4 allows upper, lower and
    mixed case for the same UUID, and AHP does not define "canonical"; with the
    default settings both spellings are accepted and treated as one key.
    See docs/FINDINGS.md.
    """
    if not _UUID_RE.fullmatch(value):
        raise HeaderError(
            IDEMPOTENCY_KEY_HEADER,
            "must be a bare UUID in 8-4-4-4-12 hexadecimal form, without quotes or braces",
        )
    if require_lowercase and value != value.lower():
        raise HeaderError(IDEMPOTENCY_KEY_HEADER, "must use lowercase hexadecimal digits")
    return value.lower()


def parse_client_origin(value: str, *, strict: bool = False) -> Origin:
    """8.2: an RFC 6454 ASCII-serialized HTTPS origin, no path, slash, query, fragment or userinfo."""
    try:
        return parse_origin(value, strict=strict)
    except URLRuleError as exc:
        raise HeaderError(CLIENT_ORIGIN_HEADER, str(exc)) from None
