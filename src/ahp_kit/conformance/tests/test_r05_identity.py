"""Authentication and client binding (sections 6, 8.2, 12 and 13.2, 16.3 no. 13)."""

from __future__ import annotations

import secrets

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import require_no_side_effects, require_rejected, totals
from ahp_kit.conformance.plugin import must
from ahp_kit.wire.urls import parse_origin


def _need(target, role):
    if target.identity(role) is None:
        pytest.skip(f"the target configuration has no [{role}] identity")


@pytest.mark.ahp(id="R-ID-01", section="6", level="MUST",
                 title="A handoff without credentials is rejected and creates nothing")
def test_missing_credentials(probe, verdict):
    before = totals(probe)
    exchange = probe.handoff(p.package(), omit=("Authorization",))
    require_rejected(exchange, verdict, 401, "a handoff without credentials")
    require_no_side_effects(probe, verdict, before, "the unauthenticated request")


@pytest.mark.ahp(id="R-ID-02", section="6", level="MUST", matrix=("M12",),
                 title="A handoff with an expired or invalid credential is rejected and creates nothing")
def test_invalid_credentials(probe, verdict, target):
    before = totals(probe)
    if target.expired_token:
        token, what = target.expired_token, "an expired credential"
    else:
        token, what = "synthetic-invalid-" + secrets.token_urlsafe(24), "an invalid credential"
        verdict.note("No expired credential was configured; an invalid random token was used instead.")
    exchange = probe.handoff(p.package(), token=token)
    require_rejected(exchange, verdict, 401, f"a handoff with {what}")
    require_no_side_effects(probe, verdict, before, "the request with a bad credential")


@pytest.mark.ahp(id="R-ID-03", section="12", level="SHOULD",
                 title="A 401 response carries a WWW-Authenticate challenge")
def test_www_authenticate(probe, verdict):
    exchange = probe.handoff(p.package(), omit=("Authorization",))
    if exchange.status != 401:
        pytest.skip(f"the target answered {exchange.status}, not 401")
    if not exchange.headers.get("www-authenticate"):
        verdict.warn("the 401 response has no WWW-Authenticate field")


@pytest.mark.ahp(id="R-ID-04", section="13.2", level="MUST", interop=(13,), matrix=("M11",),
                 title="A valid credential asserting an unknown client origin is rejected")
def test_unknown_origin(probe, verdict):
    before = totals(probe)
    exchange = probe.handoff(p.package(), client_origin="https://attacker.example")
    require_rejected(exchange, verdict, 422, "an unknown client origin")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-ID-05", section="13.2", level="MUST", interop=(13,),
                 title="A valid credential asserting an unknown client ID is rejected")
def test_unknown_client_id(probe, verdict):
    before = totals(probe)
    exchange = probe.handoff(p.package(), client_id="synthetic-unknown-agent")
    require_rejected(exchange, verdict, 422, "an unknown client ID")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-ID-06", section="13.2", level="MUST", interop=(13,),
                 title="Credentials of one client asserting another configured client are rejected (confused deputy)")
def test_confused_deputy(probe, verdict, target):
    _need(target, "second_client")
    other = target.second_client
    before = totals(probe)
    exchange = probe.handoff(p.package(), client_id=other.client_id, client_origin=other.client_origin)
    require_rejected(exchange, verdict, 403, "another client's ID and origin")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-ID-07", section="6", level="MUST", interop=(13,),
                 title="The own client ID combined with another configured client's origin is rejected")
def test_mixed_identity(probe, verdict, target):
    _need(target, "second_client")
    before = totals(probe)
    exchange = probe.handoff(p.package(), client_origin=target.second_client.client_origin)
    require_rejected(exchange, verdict, 403, "the own client ID with another client's origin")
    require_no_side_effects(probe, verdict, before, "the rejected request")


BAD_ORIGINS = {
    "trailing-slash": lambda o: o + "/",
    "path": lambda o: o + "/app",
    "http-scheme": lambda o: "http://" + o.split("://", 1)[1],
    "user-information": lambda o: "https://user@" + o.split("://", 1)[1],
    "query": lambda o: o + "?x=1",
}


@pytest.mark.ahp(id="R-ID-08", section="8.2", level="MUST", interop=(13,),
                 title="A malformed Handoff-Client-Origin is rejected")
@pytest.mark.parametrize("variant", list(BAD_ORIGINS))
def test_malformed_origin(probe, verdict, target, variant):
    before = totals(probe)
    exchange = probe.handoff(p.package(), client_origin=BAD_ORIGINS[variant](target.user_a.client_origin))
    require_rejected(exchange, verdict, 400, f"a client origin with {variant}")
    require_no_side_effects(probe, verdict, before, "the rejected request")


BAD_CLIENT_IDS = {"too-long": "a" * 129, "space": "alpha agent", "slash": "alpha/agent", "empty": ""}


@pytest.mark.ahp(id="R-ID-09", section="8.2", level="MUST", interop=(13,),
                 title="A Handoff-Client-Id that breaks the v1 syntax is rejected")
@pytest.mark.parametrize("variant", list(BAD_CLIENT_IDS))
def test_malformed_client_id(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(p.package(), client_id=BAD_CLIENT_IDS[variant])
    require_rejected(exchange, verdict, 400, f"a client ID that is {variant}")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-ID-10", section="8.2", level="MUST", interop=(13,),
                 title="The configured origin written with its default port or an uppercase host: accepted or rejected")
@pytest.mark.parametrize("variant", ["default-port", "uppercase-host"])
def test_origin_spelling(probe, verdict, target, variant):
    origin = parse_origin(target.user_a.client_origin)
    if origin.port != 443:
        pytest.skip("the configured client origin does not use the default port")
    if variant == "default-port":
        spelled = f"https://{origin.host}:443"
    else:
        if origin.host.upper() == origin.host:
            pytest.skip("the configured client host has no letters")
        spelled = f"https://{origin.host.upper()}"
    exchange = probe.handoff(p.package(), client_origin=spelled)
    must(exchange.status is not None and exchange.status < 500, f"got {exchange.status or exchange.error}")
    if exchange.status == 200:
        verdict.ambiguous(f"'{variant}' spelling normalized and accepted (200)")
    else:
        verdict.ambiguous(f"'{variant}' spelling rejected as not an RFC 6454 serialization ({exchange.status})")
