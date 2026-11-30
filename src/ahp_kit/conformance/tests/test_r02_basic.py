"""Minimal handoff, conversation and inline resources (16.3 nos. 2 to 5)."""

from __future__ import annotations

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import (
    describe,
    recommend_rejected,
    require_no_side_effects,
    require_rejected,
    require_success,
    stored_resources,
    stored_transfer,
    totals,
    transfers_in_thread,
)
from ahp_kit.conformance.plugin import must
from ahp_kit.conformance.probe_receiver import new_id, redirect_problems

# --- 16.3 no. 2 ---------------------------------------------------------------------------


@pytest.mark.ahp(id="R-MIN-01", section="9", level="MUST", interop=(2,), matrix=("M01",),
                 title="A minimal package (empty conversation and resources) gives 200 and a valid redirect URL")
def test_minimal_package(probe, verdict):
    thread = new_id()
    require_success(probe.handoff(p.package(), thread=thread), probe, "the minimal transfer")
    count = transfers_in_thread(probe, "user_a", thread)
    if count is None:
        verdict.note("The number of continuations was not checked: no inspection endpoint.")
    else:
        must(count == 1, f"expected one continuation, found {count}")


@pytest.mark.ahp(id="R-MIN-02", section="9", level="SHOULD", interop=(2,),
                 title="The success response carries Cache-Control: no-store")
def test_success_no_store(probe, verdict):
    exchange = probe.handoff(p.package())
    require_success(exchange, probe)
    if "no-store" not in exchange.headers.get("cache-control", "").lower():
        verdict.warn("the success response has no Cache-Control: no-store")


@pytest.mark.ahp(id="R-MIN-03", section="9", level="SHOULD", interop=(2,),
                 title="The redirect URL is on a receiver origin the sender has configured")
def test_redirect_on_configured_origin(probe, verdict):
    exchange = probe.handoff(p.package())
    url = require_success(exchange, probe)
    _, deviations = redirect_problems(url, probe.target)
    for deviation in deviations:
        verdict.warn(deviation)


# --- 16.3 no. 3 ---------------------------------------------------------------------------


@pytest.mark.ahp(id="R-CONV-01", section="8.5", level="MUST", interop=(3,),
                 title="Several text messages whose content is a single block object are accepted")
def test_single_block_form(probe):
    conversation = [p.text_message(m["role"], m["content"][0]["text"], single=True) for m in p.CONVERSATION]
    require_success(probe.handoff(p.package(conversation=conversation)), probe)


@pytest.mark.ahp(id="R-CONV-02", section="8.5", level="MUST", interop=(3,),
                 title="Several text messages whose content is an array of blocks are accepted")
def test_array_form(probe):
    require_success(probe.handoff(p.package(conversation=p.CONVERSATION)), probe)


@pytest.mark.ahp(id="R-CONV-03", section="8.5", level="MUST", interop=(3,),
                 title="Mixed forms and several blocks per message are accepted and the text arrives")
def test_mixed_forms_text_arrives(probe, verdict):
    thread = new_id()
    conversation = [
        p.text_message("user", "Synthetic mixed 1", single=True),
        {"role": "assistant", "content": [{"type": "text", "text": "Synthetic mixed 2a"},
                                          {"type": "text", "text": "Synthetic mixed 2b"}]},
        p.text_message("user", "Synthetic mixed 3"),
    ]
    require_success(probe.handoff(p.package(conversation=conversation), thread=thread), probe)
    stored = stored_transfer(probe, thread)
    if stored is None:
        verdict.note("Whether the text arrived was not checked: no inspection endpoint.")
        return
    messages = stored["messages"]
    expected = [p.sha256("Synthetic mixed 1"), p.sha256("Synthetic mixed 2a\nSynthetic mixed 2b"),
                p.sha256("Synthetic mixed 3")]
    must([m["text_sha256"] for m in messages] == expected, "the stored messages differ from the sent text")


# --- 16.3 nos. 4 and 5 --------------------------------------------------------------------


@pytest.mark.ahp(id="R-RES-01", section="8.6", level="MUST", interop=(4,), matrix=("M07",),
                 title="An inline_text resource is accepted and its text is available to the task")
def test_inline_text(probe, verdict):
    thread = new_id()
    text = "Synthetic note: focus on clauses 8.1 and 8.2 of test agreement A."
    require_success(probe.handoff(p.package(resources=[p.inline_text("notes.txt", text)]), thread=thread), probe)
    resources = stored_resources(probe, thread)
    if resources is None:
        verdict.note("Whether the text arrived was not checked: no inspection endpoint.")
        return
    must(len(resources) == 1 and resources[0]["text_sha256"] == p.sha256(text), "the stored text differs from the sent text")


@pytest.mark.ahp(id="R-RES-02", section="8.6", level="MUST", interop=(4,),
                 title="A valid inline_blob resource is accepted and decodes to the sent bytes")
def test_inline_blob(probe, verdict):
    thread = new_id()
    resource = p.inline_blob("exhibit.pdf", p.BLOB_BYTES, "application/pdf")
    require_success(probe.handoff(p.package(resources=[resource]), thread=thread), probe)
    resources = stored_resources(probe, thread)
    if resources is None:
        verdict.note("The stored bytes were not checked: no inspection endpoint.")
        return
    must(len(resources) == 1 and resources[0]["blob_sha256"] == p.sha256(p.BLOB_BYTES),
         "the stored bytes differ from the sent bytes")


@pytest.mark.ahp(id="R-RES-03", section="8.6", level="MUST", interop=(4,), matrix=("M08",),
                 title="Inline base64 with characters outside the RFC 4648 alphabet rejects the whole transfer "
                       "(RFC 4648 section 3.3 requires decoders to reject it)")
@pytest.mark.parametrize("variant", list(p.NON_ALPHABET_BASE64), ids=lambda v: v.replace(" ", "-"))
def test_non_alphabet_base64(probe, verdict, variant):
    before = totals(probe)
    resource = {"name": "exhibit.pdf", "blob": {"type": "inline_blob", "mime_type": "application/pdf",
                                                "data": p.NON_ALPHABET_BASE64[variant]}}
    exchange = probe.handoff(p.package(resources=[resource]))
    require_rejected(exchange, verdict, 422, f"base64 with {variant}")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-RES-10", section="8.6, 12", level="RECOMMENDED", interop=(4,),
                 title="Inline base64 without its padding is rejected with 422")
def test_unpadded_base64(probe, verdict):
    thread = new_id()
    before = totals(probe)
    resource = {"name": "exhibit.bin", "blob": {"type": "inline_blob", "mime_type": "application/octet-stream",
                                                "data": p.UNPADDED_BASE64}}
    exchange = probe.handoff(p.package(resources=[resource]), thread=thread)
    if recommend_rejected(exchange, verdict, 422, "base64 without padding"):
        require_no_side_effects(probe, verdict, before, "the rejected transfer")
        return
    resources = stored_resources(probe, thread) if exchange.status == 200 else None
    if resources:
        must(resources[0]["blob_sha256"] == p.sha256(p.UNPADDED_BASE64_BYTES),
             "the accepted unpadded base64 was decoded to other bytes")


@pytest.mark.ahp(id="R-RES-04", section="10", level="MUST", interop=(4,), matrix=("M08",),
                 title="One invalid resource next to a valid one rejects the whole transfer, nothing is stored")
def test_partial_resource_set(probe, verdict):
    before = totals(probe)
    resources = [p.inline_text("valid.txt", "Synthetic valid resource."),
                 {"name": "broken.pdf", "blob": {"type": "inline_blob", "mime_type": "application/pdf", "data": "not base64!"}}]
    require_rejected(probe.handoff(p.package(resources=resources)), verdict, 422, "a transfer with one broken resource")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-RES-05", section="8.6", level="MUST", interop=(5,),
                 title="A resource with blob and text representations is accepted and kept as one resource")
def test_dual_representation(probe, verdict):
    thread = new_id()
    text = "Synthetic extracted text of the test agreement."
    resource = p.inline_blob("agreement.pdf", p.BLOB_BYTES, "application/pdf")
    resource["text"] = {"type": "inline_text", "mime_type": "text/plain; charset=utf-8", "data": text}
    require_success(probe.handoff(p.package(resources=[resource]), thread=thread), probe)
    resources = stored_resources(probe, thread)
    if resources is None:
        verdict.not_observable("the transfer was accepted; whether both representations stay one resource needs "
                               "the inspection endpoint")
    must(len(resources) == 1, f"one logical resource was stored as {len(resources)}")
    blob, kept_text = resources[0]["blob_sha256"], resources[0]["text_sha256"]
    must(blob is not None or kept_text is not None, "the transfer succeeded, but neither representation is stored")
    must(blob in (None, p.sha256(p.BLOB_BYTES)), "the stored blob differs from the sent bytes")
    must(kept_text in (None, p.sha256(text)), "the stored text differs from the sent text")
    if blob is None or kept_text is None:
        verdict.note(f"Only the {'text' if blob is None else 'blob'} representation is stored; 8.6 lets a "
                     "receiver use one or both.")


@pytest.mark.ahp(id="R-RES-06", section="8.6, 12", level="RECOMMENDED",
                 title="A resource with neither blob nor text is rejected with 422")
def test_resource_without_representation(probe, verdict):
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[{"name": "agreement.pdf", "description": "Synthetic."}]))
    if recommend_rejected(exchange, verdict, 422, "a resource without blob and text"):
        require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-RES-07", section="5.2", level="MUST",
                 title="An unknown resource representation type rejects the transfer")
def test_unknown_representation_type(probe, verdict):
    before = totals(probe)
    resource = {"name": "data.json", "text": {"type": "inline_json", "mime_type": "application/json", "data": "{}"}}
    require_rejected(probe.handoff(p.package(resources=[resource])), verdict, 422, "an unknown representation type")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-RES-08", section="8.6", level="MUST",
                 title="Resource names need not be unique: two resources with one name are both kept")
def test_duplicate_names(probe, verdict):
    thread = new_id()
    resources = [p.inline_text("notes.txt", "Synthetic first note."), p.inline_text("notes.txt", "Synthetic second note.")]
    require_success(probe.handoff(p.package(resources=resources), thread=thread), probe)
    resources = stored_resources(probe, thread)
    if resources is None:
        verdict.note("The number of stored resources was not checked: no inspection endpoint.")
        return
    must(len(resources) == 2, "resources with the same name were merged or dropped")


@pytest.mark.ahp(id="R-RES-09", section="8.6", level="MUST",
                 title="A resource name of only whitespace: accepted as non-empty, or rejected like an empty objective")
def test_whitespace_only_name(probe, verdict):
    exchange = probe.handoff(p.package(resources=[p.inline_text("   ", "Synthetic note.")]))
    must(exchange.status is not None and exchange.status < 500,
         f"a whitespace-only name got {describe(exchange)}; a receiver MUST use HTTP status semantics consistently (12)")
    if exchange.status == 200:
        require_success(exchange, probe)
        verdict.ambiguous("a whitespace-only name was accepted (it is a non-empty string)")
    else:
        verdict.ambiguous(f"a whitespace-only name was rejected as empty ({exchange.status})")
