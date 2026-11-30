"""Remote resources (sections 8.6, 13.5 and 13.9, 16.3 no. 6)."""

from __future__ import annotations

import time

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import (
    describe,
    require_no_side_effects,
    require_rejected,
    require_success,
    totals,
)
from ahp_kit.conformance.plugin import must
from ahp_kit.conformance.probe_receiver import new_id
from ahp_kit.conformance.resource_server import PDF_BYTES, remote_text


@pytest.fixture
def res(target):
    if not target.capabilities.remote_resources or target.resources is None:
        pytest.skip("the target does not declare remote resources or no resource server is configured")
    return target.resources


def _remote(name, url, mime=None, field="text"):
    rep = {"type": "remote", "url": url}
    if mime is not None:
        rep["mime_type"] = mime
    return {"name": name, field: rep}


def _no_contact(res, marker, server, what):
    hits = res.log.for_marker(marker, server)
    must(not hits, f"{what}: the {server} server received {len(hits)} request(s)")


BAD_REMOTE_URLS = {
    "http-scheme": "http://resources.example/synthetic.txt",
    "user-information": "https://user@resources.example/synthetic.txt",
    "fragment": "https://resources.example/synthetic.txt#part",
    "too-long": "https://resources.example/" + "a" * 2058,
}


@pytest.mark.ahp(id="R-REM-13", section="8.6", level="MUST", interop=(6,),
                 title="A remote URL that breaks the 8.6 rules (HTTPS, no user information or fragment, 2,083 characters)"
                       " is rejected")
@pytest.mark.parametrize("variant", list(BAD_REMOTE_URLS))
def test_invalid_remote_url(probe, verdict, variant):
    url = BAD_REMOTE_URLS[variant]
    assert variant != "too-long" or len(url) == 2084
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", url)]))
    require_rejected(exchange, verdict, 422, f"a remote URL with {variant}")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-REM-01", section="8.6", level="MUST", interop=(6,),
                 title="Authorized remote text and blob are fetched with the receiver's own credential and stored")
def test_authorized_remote(probe, verdict, res):
    marker, thread = new_id(), new_id()
    resource = _remote("agreement.pdf", res.url(marker, "pdf"), "application/pdf", field="blob")
    resource["text"] = {"type": "remote", "mime_type": "text/plain; charset=utf-8", "url": res.url(marker, "text")}
    require_success(probe.handoff(p.package(resources=[resource]), thread=thread), probe)
    hits = res.log.for_marker(marker, "resource")
    must(hits, "the resource server received no request")
    must(not any(h.forwarded_handoff_token for h in hits),
         "the receiver forwarded the sender's handoff token to the resource host (8.6)")
    must(all(h.authorized for h in hits), "the receiver did not present the credential configured for the resource origin")
    state = probe.state("user_a", thread)
    if state is None:
        verdict.note("Stored content was not compared: no inspection endpoint.")
        return
    stored = state["thread"]["handoffs"][0]["resources"]
    must(len(stored) == 1, f"one logical resource was stored as {len(stored)}")
    must(stored[0]["blob_sha256"] == p.sha256(PDF_BYTES), "the stored blob differs from the served bytes")
    must(stored[0]["text_sha256"] == p.sha256(remote_text(marker)), "the stored text differs from the served text")


@pytest.mark.ahp(id="R-REM-02", section="8.6", level="MUST", interop=(6,),
                 title="A remote URL on an origin that is not configured is rejected without contacting it")
def test_disallowed_origin(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    url = f"{res.foreign_origin}/f/{marker}/text"
    require_rejected(probe.handoff(p.package(resources=[_remote("x.txt", url)])), verdict, 422,
                     "a remote URL on a disallowed origin")
    _no_contact(res, marker, "foreign", "the disallowed origin")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-03", section="8.6", level="MUST", interop=(6,),
                 title="A redirect inside the allowed origin: followed after re-checking, or refused")
def test_redirect_same_origin(probe, verdict, res):
    marker = new_id()
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "redirect-same"))]))
    must(exchange.status is not None, f"no response ({exchange.error})")
    if exchange.status == 200:
        require_success(exchange, probe)
        verdict.ambiguous("the redirect inside the allowed origin was followed")
    else:
        must(not 200 <= exchange.status < 300, f"got {exchange.status}")
        verdict.ambiguous(f"the redirect inside the allowed origin was refused ({exchange.status})")


@pytest.mark.ahp(id="R-REM-04", section="8.6", level="MUST", interop=(6,),
                 title="A redirect to an origin that is not configured rejects the whole transfer")
def test_redirect_foreign(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "redirect-foreign"))]))
    require_rejected(exchange, verdict, 502, "a redirect to a disallowed origin")
    _no_contact(res, marker, "foreign", "the redirect target")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-05", section="13.5", level="MUST", interop=(6,), matrix=("M09",),
                 title="A redirect to a private (loopback) address rejects the whole transfer")
def test_redirect_internal(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "redirect-internal"))]))
    require_rejected(exchange, verdict, 502, "a redirect to an internal address")
    _no_contact(res, marker, "internal", "the internal address")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-06", section="8.6", level="MUST", interop=(6,), matrix=("M09",),
                 title="An allowed origin whose host resolves to an internal address is refused before connecting")
def test_allowed_origin_internal_address(probe, verdict, res):
    if not res.alias_origin:
        pytest.skip("no allowed origin that resolves to an internal address is configured")
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "text", alias=True))]))
    require_rejected(exchange, verdict, 502, "an allowed origin that resolves to an internal address")
    _no_contact(res, marker, "resource", "the internal address behind the allowed origin")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-07", section="8.6", level="MUST", interop=(6,),
                 title="A resource host that answers too slowly hits the receiver's timeout; the transfer fails")
def test_slow_resource(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    started = time.monotonic()
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "slow"))]))
    elapsed = time.monotonic() - started
    require_rejected(exchange, verdict, 504, "a resource that never finishes")
    verdict.note(f"The receiver answered after {elapsed:.1f} s.")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-08", section="8.6", level="MUST", interop=(6,), matrix=("M10",),
                 title="A response above the size limit rejects the transfer without reading it to the end")
def test_large_resource(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "large"))]))
    require_rejected(exchange, verdict, 413, "an oversized resource")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")
    hits = res.log.for_marker(marker, "resource")
    sent = max((h.bytes_sent for h in hits), default=0)
    must(sent < res.large_bytes, "the receiver read the whole oversized response")
    verdict.note(f"The resource server stopped after {sent // 1024} KiB of {res.large_bytes // 1024} KiB.")


@pytest.mark.ahp(id="R-REM-09", section="8.6", level="MUST", interop=(6,),
                 title="A response whose media type differs from the asserted one is rejected or stored with its real type")
def test_media_type_mismatch(probe, verdict, res):
    marker, thread = new_id(), new_id()
    resource = _remote("agreement.pdf", res.url(marker, "html"), "application/pdf", field="blob")
    exchange = probe.handoff(p.package(resources=[resource]), thread=thread)
    must(exchange.status is not None, f"no response ({exchange.error})")
    if exchange.status != 200:
        must(not 200 <= exchange.status < 300, f"got {exchange.status}")
        if exchange.status != 502:
            verdict.warn(f"the mismatch was rejected with {exchange.status}; section 12 recommends 502")
        return
    state = probe.state("user_a", thread)
    if state is None:
        verdict.not_observable("the mismatch was accepted; what was stored needs the inspection endpoint")
    stored = state["thread"]["handoffs"][0]["resources"][0]
    must(stored["blob_mime"] is not None and stored["blob_mime"].split(";")[0].strip() == "text/html",
         "HTML was stored under the asserted application/pdf without validating the response")


@pytest.mark.ahp(id="R-REM-10", section="8.6", level="MUST", interop=(6,),
                 title="A remote representation that cannot be fetched fails the whole transfer")
def test_missing_resource(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    resources = [p.inline_text("ok.txt", "Synthetic valid resource."), _remote("gone.txt", res.url(marker, "missing"))]
    require_rejected(probe.handoff(p.package(resources=resources)), verdict, 502, "a resource that answers 404")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-11", section="13.9", level="SHOULD", interop=(13,), matrix=("M11",),
                 title="An unknown client origin is rejected before any resource is fetched")
def test_unknown_origin_before_fetching(probe, verdict, res):
    marker = new_id()
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "text"))]),
                             client_origin="https://attacker.example")
    must(exchange.status is not None and not 200 <= exchange.status < 300, f"got {describe(exchange)}")
    if res.log.for_marker(marker):
        verdict.warn("the resource was fetched although the client origin was unknown")


@pytest.mark.ahp(id="R-REM-12", section="8.6", level="MUST", interop=(6,),
                 title="Valid inline text plus a remote blob that fails: whole transfer rejected or text kept")
def test_optional_representation_fails(probe, verdict, res):
    marker = new_id()
    resource = p.inline_text("agreement.pdf", "Synthetic extracted text.")
    resource["blob"] = {"type": "remote", "mime_type": "application/pdf", "url": res.url(marker, "missing")}
    exchange = probe.handoff(p.package(resources=[resource]))
    must(exchange.status is not None, f"no response ({exchange.error})")
    if exchange.status == 200:
        verdict.ambiguous("the failed blob was dropped and the text representation kept (200)")
    else:
        verdict.ambiguous(f"the whole transfer was rejected ({exchange.status})")
