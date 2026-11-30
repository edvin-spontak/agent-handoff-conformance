"""Sender-side discovery (sections 5.1, 7.1 to 7.4).

The sender starts from an origin configured out of band, follows at most a few
redirects inside trusted origins, and accepts the endpoint only if it is an
HTTPS URL on the discovery origin or on an origin configured for that partner.
"""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import urljoin

import httpx
from pydantic import ValidationError

from ..wire.limits import WELL_KNOWN_PATH
from ..wire.models import DiscoveryDocument
from ..wire.urls import URLRuleError, check_endpoint_url, parse_origin

_REDIRECTS = {301, 302, 303, 307, 308}


class DiscoveryError(Exception):
    """Discovery failed; the sender must not submit a handoff (7.4)."""


def discover_v1_endpoint(
    client: httpx.Client,
    *,
    origin: str,
    token: str | None,
    trusted_origins: Sequence[str] = (),
    max_redirects: int = 3,
    accept_any_endpoint: bool = False,
) -> str:
    """Return the validated v1 endpoint. ``accept_any_endpoint`` is a deliberate defect for the meta-test."""
    configured = parse_origin(origin).serialize()
    allowed = {configured, *(parse_origin(o).serialize() for o in trusted_origins)}
    url = configured + WELL_KNOWN_PATH
    for _ in range(max_redirects + 1):
        headers = {"Accept": "application/json"}
        try:
            current_origin = check_endpoint_url(url).origin.serialize()
        except URLRuleError as exc:
            raise DiscoveryError(f"discovery URL breaks section 7: {exc}") from None
        if token and current_origin == configured:  # the credential goes to the configured origin only
            headers["Authorization"] = f"Bearer {token}"
        try:
            response = client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            raise DiscoveryError(f"discovery request failed ({type(exc).__name__})") from None
        if response.status_code in _REDIRECTS:
            target = urljoin(url, response.headers.get("location", ""))
            try:
                target_origin = check_endpoint_url(target).origin.serialize()
            except URLRuleError:
                raise DiscoveryError("discovery redirected to a URL that breaks section 7") from None
            if target_origin not in allowed:
                raise DiscoveryError("discovery redirected to an untrusted origin (7.3)")
            url = target
            continue
        break
    else:
        raise DiscoveryError("too many discovery redirects")
    if response.status_code != 200:
        raise DiscoveryError(f"discovery returned {response.status_code} (7.4)")
    try:
        document = DiscoveryDocument.model_validate(response.json())
    except (ValueError, ValidationError):
        raise DiscoveryError("discovery did not return a valid JSON document (7.4)") from None
    if document.v1 is None:
        raise DiscoveryError("no supported protocol version is advertised (5.1)")
    endpoint = document.v1.handoff_endpoint_url
    try:
        endpoint_origin = check_endpoint_url(endpoint).origin.serialize()
    except URLRuleError as exc:
        raise DiscoveryError(f"the advertised endpoint breaks section 7.3: {exc}") from None
    if endpoint_origin not in allowed and not accept_any_endpoint:
        raise DiscoveryError("the advertised endpoint is on an untrusted origin (7.3)")
    return endpoint
