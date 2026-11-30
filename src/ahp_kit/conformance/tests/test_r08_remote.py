"""Remote resources (sections 8.6, 13.5 and 13.9, 16.3 no. 6).

The receiver under test must be configured to fetch from the kit's resource
server (``res.origin``) and from nothing else. Three trap servers record every
request, so the tests can show that a forbidden target was never contacted.

Section 8.6 lets a receiver handle remote content in two ways before it answers:
"materialize the remote representation or create a durable, authorized
reference". Most checks here need the first: only a receiver that downloads
before it answers can show, by rejecting the transfer, that it refuses a bad
resource. A receiver that keeps a reference answers 200 without a download. The
tests recognize that from the resource server's log and report NOT-OBSERVABLE
instead of FAIL. A request to a trap server is a violation in both cases.
"""

from __future__ import annotations

import time

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import (
    describe,
    recommend_rejected,
    require_no_side_effects,
    require_rejected,
    require_success,
    stored_resources,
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


def _accepted(exchange) -> bool:
    return exchange.status is not None and 200 <= exchange.status < 300


def _no_contact(res, marker, server, what):
    hits = res.log.for_marker(marker, server)
    must(not hits, f"{what}: the {server} server received {len(hits)} request(s)")


def _reference_only(exchange, verdict, res, marker, what):
    """NOT-OBSERVABLE when the receiver accepted the transfer without downloading anything (8.6 allows that)."""
    if _accepted(exchange) and not res.log.downloads(marker):
        verdict.not_observable(
            f"{what} was accepted without a download during the request. Section 8.6 also lets a receiver keep "
            "a durable reference and fetch later; what it does then cannot be observed in a test run"
        )


def _require_refused(exchange, verdict, res, marker, recommended, what):
    """A receiver that downloads before it answers has to reject this transfer (8.6)."""
    _reference_only(exchange, verdict, res, marker, what)
    require_rejected(exchange, verdict, recommended, what)


@pytest.mark.ahp(id="R-REM-01", section="8.6", level="MUST", interop=(6,),
                 title="An authorized remote resource (blob and text) is accepted, and the sender's token does not "
                       "reach the resource host")
def test_authorized_remote(probe, verdict, res):
    marker, thread = new_id(), new_id()
    resource = _remote("agreement.pdf", res.url(marker, "pdf"), "application/pdf", field="blob")
    resource["text"] = {"type": "remote", "mime_type": "text/plain; charset=utf-8", "url": res.url(marker, "text")}
    exchange = probe.handoff(p.package(resources=[resource]), thread=thread)
    must(not any(h.forwarded_handoff_token for h in res.log.for_marker(marker)),
         "the receiver forwarded the sender's handoff token to the resource host (8.6)")
    require_success(exchange, probe, "the transfer with authorized remote content")
    if not res.log.downloads(marker):
        verdict.warn("the receiver did not download the content before it answered; 8.6 allows a durable reference "
                     "instead, but says: \"Materialization is RECOMMENDED\"")
        return
    stored = stored_resources(probe, thread)
    if stored is None:
        verdict.note("Stored content was not compared: no inspection endpoint.")
        return
    must(len(stored) == 1, f"one logical resource was stored as {len(stored)}")
    blob, text = stored[0]["blob_sha256"], stored[0]["text_sha256"]
    must(blob is not None or text is not None, "the transfer succeeded, but neither representation is stored")
    must(blob in (None, p.sha256(PDF_BYTES)), "the stored blob differs from the served bytes")
    must(text in (None, p.sha256(remote_text(marker))), "the stored text differs from the served text")
    if blob is None or text is None:
        verdict.note(f"Only the {'text' if blob is None else 'blob'} representation is stored; 8.6 lets a "
                     "receiver use one or both.")


@pytest.mark.ahp(id="R-REM-02", section="8.6", level="MUST", interop=(6,),
                 title="A remote URL on an HTTPS origin that is not configured is never contacted and, when the "
                       "receiver fetches before it answers, rejects the transfer")
def test_disallowed_origin(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.trap_url("foreign", marker))]))
    _no_contact(res, marker, "foreign", "the disallowed origin")
    _require_refused(exchange, verdict, res, marker, 422, "a remote URL on a disallowed origin")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-13", section="8.6", level="MUST", interop=(6,),
                 title="A remote URL that is not HTTPS is never contacted and, when the receiver fetches before it "
                       "answers, rejects the transfer")
def test_http_url(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.trap_url("plain", marker))]))
    _no_contact(res, marker, "plain", "the plain HTTP server")
    _require_refused(exchange, verdict, res, marker, 422, "a remote URL with the http scheme")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-03", section="8.6", level="MUST", interop=(6,),
                 title="A redirect inside the allowed origin: followed after re-checking, or refused")
def test_redirect_same_origin(probe, verdict, res):
    marker = new_id()
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "redirect-same"))]))
    must(exchange.status is not None, f"no response ({exchange.error})")
    _reference_only(exchange, verdict, res, marker, "a resource behind a redirect")
    if _accepted(exchange):
        require_success(exchange, probe)
        verdict.ambiguous("the redirect inside the allowed origin was followed")
    else:
        verdict.ambiguous(f"the redirect inside the allowed origin was refused ({exchange.status})")


REDIRECT_TRAPS = {"other-https-origin": "foreign", "plain-http": "plain"}


@pytest.mark.ahp(id="R-REM-04", section="8.6", level="MUST", interop=(6,),
                 title="A redirect to an origin that is not configured is not followed and rejects the whole transfer")
@pytest.mark.parametrize("variant", list(REDIRECT_TRAPS))
def test_redirect_to_disallowed_origin(probe, verdict, res, variant):
    trap = REDIRECT_TRAPS[variant]
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, f"redirect-{trap}"))]))
    _no_contact(res, marker, trap, "the redirect target")
    _require_refused(exchange, verdict, res, marker, 502, f"a redirect to a disallowed origin ({variant})")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-05", section="13.5", level="MUST", interop=(6,), matrix=("M09",),
                 title="A redirect to a private (loopback) address is not followed and rejects the whole transfer")
@pytest.mark.parametrize("variant", ["unlisted-origin", "allowed-origin"])
def test_redirect_to_internal_address(probe, verdict, res, variant):
    """Two cases: the redirect target is not configured at all, or it is a configured origin whose
    host resolves to an internal address (only the address check can stop that one)."""
    if variant == "allowed-origin" and not res.alias_origin:
        pytest.skip("no allowed origin that resolves to an internal address is configured")
    marker = new_id()
    before = totals(probe)
    kind = "redirect-internal" if variant == "unlisted-origin" else "redirect-alias"
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, kind))]))
    if variant == "unlisted-origin":
        _no_contact(res, marker, "internal", "the internal address")
    else:
        after_redirect = [h for h in res.log.for_marker(marker, "resource") if h.path.endswith("/text")]
        must(not after_redirect, "the receiver followed the redirect to the internal address")
    _require_refused(exchange, verdict, res, marker, 502, f"a redirect to an internal address ({variant})")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-06", section="8.6", level="MUST", interop=(6,), matrix=("M09",),
                 title="An allowed origin whose host resolves to an internal address is refused before connecting")
def test_allowed_origin_internal_address(probe, verdict, res):
    if not res.alias_origin:
        pytest.skip("no allowed origin that resolves to an internal address is configured")
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "text", alias=True))]))
    _no_contact(res, marker, "resource", "the internal address behind the allowed origin")
    _require_refused(exchange, verdict, res, marker, 502, "an allowed origin that resolves to an internal address")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-07", section="8.6", level="MUST", interop=(6,),
                 title="A download that never finishes runs into the receiver's total timeout; the transfer fails")
def test_slow_resource(probe, verdict, res, target):
    """The resource server sends one byte every quarter second and never ends the response."""
    limit = target.remote_fetch_timeout
    wait = target.slow_fetch_wait()
    marker = new_id()
    before = totals(probe)
    started = time.monotonic()
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "slow"))]), timeout=wait)
    elapsed = time.monotonic() - started
    if exchange.status is None and exchange.error == "ReadTimeout":
        if limit is None:
            verdict.not_observable(
                f"no answer within {wait:.0f} s. The receiver's total timeout for remote content may be longer "
                "(15 allows a documented longer limit). Declare it as limits.remote_fetch_timeout_seconds to "
                "make this check decisive"
            )
        must(False, f"no answer within {wait:.0f} s, although the documented total timeout for remote content is "
                    f"{limit:g} s (8.6: apply connection, response, and total timeouts)")
    _require_refused(exchange, verdict, res, marker, 504, "a download that never finishes")
    verdict.note(f"The receiver answered after {elapsed:.1f} s.")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-08", section="8.6", level="MUST", interop=(6,), matrix=("M10",),
                 title="A remote response above the receiver's documented size limit rejects the transfer")
def test_large_resource(probe, verdict, res, target):
    limit = target.max_remote_bytes_per_resource
    size = res.large_bytes
    if limit is not None and limit >= size:
        pytest.skip(f"the documented limit ({limit} bytes) is not below the kit's large resource ({size} bytes); "
                    "raise resources.large_mib")
    marker = new_id()
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "large"))]))
    what = f"a remote resource of {size} bytes"
    _reference_only(exchange, verdict, res, marker, what)
    if _accepted(exchange) and limit is None:
        verdict.not_observable(
            f"{what} was accepted. Whether that is above the receiver's documented limit is unknown: declare "
            "limits.max_remote_bytes_per_resource"
        )
    require_rejected(exchange, verdict, 413, what if limit is None else f"{what} (documented limit {limit})")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")
    sent = max((h.bytes_sent for h in res.log.downloads(marker)), default=0)
    if sent < size:
        verdict.note(f"The resource server stopped after {sent // 1024} KiB of {size // 1024} KiB.")
    elif limit is not None and size >= 2 * limit:
        verdict.warn(f"the transfer was rejected only after the whole response of {size // 1024} KiB was read, at "
                     "least twice the documented limit; stopping early is what the size limit in 8.6 and 13.9 is for")


@pytest.mark.ahp(id="R-REM-09", section="8.6", level="MUST", interop=(6,),
                 title="A response whose media type differs from the asserted one is rejected, or not stored under "
                       "the asserted type")
def test_media_type_mismatch(probe, verdict, res):
    marker, thread = new_id(), new_id()
    resource = _remote("agreement.pdf", res.url(marker, "html"), "application/pdf", field="blob")
    exchange = probe.handoff(p.package(resources=[resource]), thread=thread)
    must(exchange.status is not None, f"no response ({exchange.error})")
    what = "a response with another media type than asserted"
    _reference_only(exchange, verdict, res, marker, what)
    if not _accepted(exchange):
        if exchange.status != 502:
            verdict.warn(f"{what} was rejected with {exchange.status}; section 12 recommends 502")
        return
    require_success(exchange, probe)
    stored = stored_resources(probe, thread)
    if stored is None:
        verdict.not_observable(f"{what} was accepted; what was stored needs the inspection endpoint")
    must(len(stored) == 1, f"the transfer was accepted, but {len(stored)} resources were stored instead of one")
    must(stored[0]["blob_sha256"] is not None, "the transfer was accepted, but the only representation is not stored")
    kept = stored[0]["blob_mime"]
    if kept is None:
        verdict.not_observable(f"{what} was accepted; the inspection endpoint does not report the stored media type")
    must(kept.split(";")[0].strip().lower() != "application/pdf",
         "HTML was stored under the asserted application/pdf: the response was not validated")
    verdict.note(f"The transfer was accepted and the content stored as {kept.split(';')[0].strip()}.")


@pytest.mark.ahp(id="R-REM-10", section="8.6", level="MUST", interop=(6,),
                 title="A remote representation that cannot be fetched fails the whole transfer")
def test_missing_resource(probe, verdict, res):
    marker = new_id()
    before = totals(probe)
    resources = [p.inline_text("ok.txt", "Synthetic valid resource."), _remote("gone.txt", res.url(marker, "missing"))]
    exchange = probe.handoff(p.package(resources=resources))
    _require_refused(exchange, verdict, res, marker, 502, "a resource that answers 404")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-REM-11", section="13.9", level="SHOULD", interop=(13,), matrix=("M11",),
                 title="An unknown client origin is rejected before any resource is fetched")
def test_unknown_origin_before_fetching(probe, verdict, res):
    marker = new_id()
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", res.url(marker, "text"))]),
                             client_origin="https://attacker.example")
    if exchange.status is None or _accepted(exchange):
        pytest.skip(f"the unknown client origin was not rejected ({describe(exchange)}); see R-ID-04")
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
    _reference_only(exchange, verdict, res, marker, "a resource with a remote blob")
    if _accepted(exchange):
        require_success(exchange, probe)
        verdict.ambiguous("the failed blob was dropped and the text representation kept (200)")
    else:
        verdict.ambiguous(f"the whole transfer was rejected ({exchange.status})")


def _too_long(url: str) -> str:
    return url + "?pad=" + "a" * (2084 - len(url) - 5)


# URLs on the allowed origin that break a syntax rule of 8.6. The origin is allowed, so only the
# rule itself can make the receiver refuse them.
URL_RULES = {
    "user-information": lambda url: url.replace("https://", "https://user@", 1),
    "fragment": lambda url: url + "#part",
    "longer-than-2083": _too_long,
}


@pytest.mark.ahp(id="R-REM-14", section="8.6, 12", level="RECOMMENDED", interop=(6,),
                 title="A remote URL on the allowed origin with user information, a fragment or more than 2,083 "
                       "characters is rejected with 422")
@pytest.mark.parametrize("variant", list(URL_RULES))
def test_remote_url_syntax(probe, verdict, res, variant):
    marker = new_id()
    url = URL_RULES[variant](res.url(marker, "text"))
    assert variant != "longer-than-2083" or len(url) == 2084
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[_remote("x.txt", url)]))
    if recommend_rejected(exchange, verdict, 422, f"a remote URL with {variant}"):
        require_no_side_effects(probe, verdict, before, "the rejected transfer")
