"""Discovery (section 7, 16.3 no. 1)."""

from __future__ import annotations

import pytest

from ahp_kit.conformance.plugin import must
from ahp_kit.wire.urls import URLRuleError, check_endpoint_url


def _v1(exchange):
    data = exchange.json()
    must(isinstance(data, dict), "the discovery body is not a JSON object")
    must(isinstance(data.get("v1"), dict), "the discovery document has no v1 object")
    url = data["v1"].get("handoff_endpoint_url")
    must(isinstance(url, str), "v1.handoff_endpoint_url is missing or not a string")
    return url


@pytest.mark.ahp(id="R-DISC-01", section="7.3", level="MUST", interop=(1,),
                 title="Authenticated discovery returns 200 with a JSON document that has v1.handoff_endpoint_url")
def test_authenticated_discovery(probe):
    exchange = probe.discover("user_a")
    must(exchange.status == 200, f"discovery returned {exchange.status or exchange.error}; section 7.3 requires 200")
    must(exchange.media_type == "application/json",
         f"discovery Content-Type is '{exchange.media_type}'; section 7.3 requires application/json")
    _v1(exchange)


@pytest.mark.ahp(id="R-DISC-02", section="7.3", level="MUST", interop=(1,),
                 title="The discovered endpoint is an absolute HTTPS URL without user information or fragment")
def test_endpoint_url_rules(probe):
    url = _v1(probe.discover("user_a"))
    try:
        check_endpoint_url(url)
    except URLRuleError as exc:
        must(False, f"v1.handoff_endpoint_url breaks section 7.3: {exc}")


@pytest.mark.ahp(id="R-DISC-03", section="7.2", level="MUST", interop=(1,),
                 title="Public discovery works without credentials when the target declares it")
def test_public_discovery(probe, target):
    if not target.capabilities.public_discovery:
        pytest.skip("the target does not declare public discovery")
    exchange = probe.discover(authenticate=False)
    must(exchange.status == 200, f"public discovery returned {exchange.status or exchange.error}")
    _v1(exchange)


@pytest.mark.ahp(id="R-DISC-04", section="7.3", level="SHOULD",
                 title="Authenticated discovery is marked Cache-Control: private, no-store or carries Vary")
def test_discovery_cache_control(probe, verdict, target):
    if target.capabilities.public_discovery:
        pytest.skip("discovery is public; the SHOULD applies to principal-specific responses")
    exchange = probe.discover("user_a")
    must(exchange.status == 200, f"discovery returned {exchange.status or exchange.error}")
    cache = exchange.headers.get("cache-control", "").lower()
    if not (("private" in cache and "no-store" in cache) or exchange.headers.get("vary")):
        verdict.warn("authenticated discovery has neither Cache-Control: private, no-store nor Vary")
