"""Origin and URL rules from AHP v1 sections 2, 7.1, 7.3, 8.2, 8.6, 9 and 13.6.

The checks are deliberately strict about characters that different URL parsers
read differently (backslashes, percent signs in hosts, hosts that end in a
number), because a sender, a receiver and a browser must agree on which origin a
URL belongs to.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .limits import MAX_REMOTE_URL_CHARS

DEFAULT_PORTS = {"https": 443, "http": 80}


class URLRuleError(ValueError):
    """A URL or origin breaks an AHP v1 rule. Messages never contain the URL itself."""


@dataclass(frozen=True, order=True)
class Origin:
    """An origin as the triple (scheme, host, port) from RFC 6454.

    `host` is lowercase. IPv6 literals keep their square brackets.
    """

    scheme: str
    host: str
    port: int

    def serialize(self) -> str:
        """RFC 6454 section 6.2 ASCII serialization (no default port)."""
        if self.port == DEFAULT_PORTS.get(self.scheme):
            return f"{self.scheme}://{self.host}"
        return f"{self.scheme}://{self.host}:{self.port}"

    def __str__(self) -> str:
        return self.serialize()


_ORIGIN_RE = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://"
    r"(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.\-]+)"
    r"(?::(?P<port>[0-9]{1,5}))?"
)
_AUTHORITY_RE = re.compile(r"(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.\-]+)(?::(?P<port>[0-9]{0,5}))?")
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?")
_NUMERIC_LABEL_RE = re.compile(r"0x[0-9a-f]*|[0-9]+")
# Whitespace, control characters, backslash and anything outside ASCII.
_FORBIDDEN_URL_CHARS = re.compile(r"[\x00-\x20\x7f\\]|[^\x00-\x7f]")


def check_host(host: str) -> str:
    """Validate a lowercase host (DNS name, dotted-decimal IPv4 or bracketed IPv6)."""
    if host.startswith("["):
        if not host.endswith("]"):
            raise URLRuleError("invalid IPv6 literal")
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise URLRuleError("invalid IPv6 literal") from None
        return host
    if not host or len(host) > 253:
        raise URLRuleError("invalid host name")
    labels = host.split(".")
    if any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise URLRuleError("invalid host name")
    if _NUMERIC_LABEL_RE.fullmatch(labels[-1]):
        # Browsers (WHATWG URL) parse a host that ends in a number as IPv4,
        # including forms like 0x7f.1. Accept only plain dotted-decimal IPv4.
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            raise URLRuleError("host ends in a number but is not a dotted-decimal IPv4 address") from None
    return host


def _check_port(text: str | None, scheme: str) -> int:
    if not text:
        return DEFAULT_PORTS[scheme]
    port = int(text)
    if not 1 <= port <= 65535:
        raise URLRuleError("port out of range")
    return port


def parse_origin(value: str, *, strict: bool = False, allow_http: bool = False) -> Origin:
    """Parse an origin such as ``https://alpha.example`` or ``https://127.0.0.1:8443``.

    A path, trailing slash, query, fragment or user information is always rejected.
    With ``strict=True`` the value must also be the exact RFC 6454 ASCII
    serialization: lowercase scheme and host, and no default port. Without it,
    ``https://Alpha.example:443`` is normalized to ``https://alpha.example``.
    Section 8.2 asks for the serialization and also asks receivers to normalize;
    see docs/FINDINGS.md.
    """
    if not isinstance(value, str):
        raise URLRuleError("origin must be a string")
    match = _ORIGIN_RE.fullmatch(value)
    if match is None:
        raise URLRuleError(
            "not an origin: expected scheme://host[:port] with no path, trailing slash, "
            "query, fragment or user information"
        )
    scheme = match["scheme"].lower()
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise URLRuleError("origin must use https")
    host = check_host(match["host"].lower())
    origin = Origin(scheme, host, _check_port(match["port"], scheme))
    if strict and origin.serialize() != value:
        raise URLRuleError(
            "not an RFC 6454 ASCII serialization (lowercase scheme and host, no default port)"
        )
    return origin


@dataclass(frozen=True)
class CheckedURL:
    url: str
    origin: Origin


def check_absolute_url(
    url: str,
    *,
    allow_fragment: bool,
    max_chars: int | None = None,
    allow_http: bool = False,
) -> CheckedURL:
    """Check an absolute URL with an authority and return it with its origin.

    Always rejected: other schemes (``javascript:``, ``data:``, ...), user
    information, whitespace, control characters, backslashes, non-ASCII
    characters and invalid hosts or ports.
    """
    if not isinstance(url, str) or not url:
        raise URLRuleError("URL must be a non-empty string")
    if max_chars is not None and len(url) > max_chars:
        raise URLRuleError(f"URL is longer than {max_chars} characters")
    if _FORBIDDEN_URL_CHARS.search(url):
        raise URLRuleError("URL contains whitespace, control, backslash or non-ASCII characters")
    try:
        parts = urlsplit(url)
    except ValueError:
        raise URLRuleError("URL cannot be parsed") from None
    scheme = parts.scheme.lower()
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise URLRuleError("URL must use https")
    if not url[len(parts.scheme) :].startswith("://"):
        raise URLRuleError("URL is not absolute")
    if "@" in parts.netloc:
        raise URLRuleError("URL contains user information")
    if not allow_fragment and "#" in url:
        raise URLRuleError("URL contains a fragment")
    authority = _AUTHORITY_RE.fullmatch(parts.netloc)
    if authority is None:
        raise URLRuleError("URL has an invalid host")
    host = check_host(authority["host"].lower())
    return CheckedURL(url, Origin(scheme, host, _check_port(authority["port"], scheme)))


def check_endpoint_url(url: str) -> CheckedURL:
    """7.3: absolute HTTPS URL without user information or fragment."""
    return check_absolute_url(url, allow_fragment=False)


def check_remote_url(url: str, *, allow_http: bool = False) -> CheckedURL:
    """8.6: absolute HTTPS URL without user information or fragment, at most 2,083 characters.

    ``allow_http`` exists only for an explicitly configured local development
    environment (8.6) and must stay off for real traffic.
    """
    return check_absolute_url(
        url, allow_fragment=False, max_chars=MAX_REMOTE_URL_CHARS, allow_http=allow_http
    )


def check_redirect_url(url: str) -> CheckedURL:
    """9 and 13.6: absolute HTTPS URL without user information."""
    return check_absolute_url(url, allow_fragment=True)
