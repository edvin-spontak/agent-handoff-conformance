"""Idempotency and retries (section 11, 16.3 nos. 7, 8 and 9)."""

from __future__ import annotations

import copy
import json
import time

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import (
    describe,
    require_exact,
    require_no_side_effects,
    require_rejected,
    require_success,
    totals,
    transfers_in_thread,
)
from ahp_kit.conformance.plugin import must
from ahp_kit.conformance.probe_receiver import new_id


def _one_effect(probe, verdict, thread, what):
    count = transfers_in_thread(probe, "user_a", thread)
    if count is None:
        verdict.note(f"{what}: the number of continuations was not checked (no inspection endpoint); "
                     "only the equal redirect URLs were compared.")
    else:
        must(count == 1, f"{what}: expected exactly one continuation, found {count}")


@pytest.mark.ahp(id="R-IDEM-01", section="11.3", level="MUST", interop=(7,),
                 title="After an unknown outcome, retries with the same key get one continuation and one URL")
def test_retry_after_unknown_outcome(probe, verdict):
    thread, key = new_id(), new_id()
    document = p.package(conversation=p.CONVERSATION, resources=[p.inline_text("notes.txt", "Synthetic note.")])
    headers = probe.handoff_headers(thread=thread, key=key)
    probe.post_and_drop(document, headers)
    time.sleep(0.5)
    committed = transfers_in_thread(probe, "user_a", thread)
    if committed is not None:
        verdict.note("Before the retry the dropped request had " + ("" if committed else "not ") +
                     "been committed by the receiver.")
    first = require_success(probe.handoff(document, headers=headers), probe, "the first retry")
    second = require_success(probe.handoff(document, headers=headers), probe, "the second retry")
    must(first == second, "the two retries got different redirect URLs (section 9 requires the same effective URL)")
    _one_effect(probe, verdict, thread, "after the unknown outcome and two retries")


@pytest.mark.ahp(id="R-IDEM-02", section="11.4", level="MUST", interop=(8,), matrix=("M03",),
                 title="Ten concurrent identical requests give one continuation and the same result for all")
def test_concurrent_duplicates(probe, verdict):
    thread, key = new_id(), new_id()
    headers = probe.handoff_headers(thread=thread, key=key)
    document = p.package(resources=[p.inline_text("notes.txt", "Synthetic concurrent note.")])
    results = probe.concurrent_handoffs(10, document, headers)
    statuses = sorted(describe(r) for r in results)
    must(len(results) == 10 and all(r.status == 200 for r in results), f"not every duplicate succeeded: {statuses}")
    urls = {r.redirect_url for r in results}
    must(len(urls) == 1, f"the duplicates got {len(urls)} different redirect URLs")
    _one_effect(probe, verdict, thread, "after ten concurrent duplicates")


@pytest.mark.ahp(id="R-IDEM-03", section="11.3", level="MUST", interop=(9,), matrix=("M02",),
                 title="Same key and same request return the same redirect URL without new side effects")
def test_replay(probe, verdict):
    thread, key = new_id(), new_id()
    document = p.package(conversation=p.CONVERSATION)
    first = require_success(probe.handoff(document, thread=thread, key=key), probe, "the first transfer")
    before = totals(probe)
    second = require_success(probe.handoff(document, thread=thread, key=key), probe, "the replay")
    must(first == second, "the replay got a different redirect URL (section 9 requires the same effective URL)")
    require_no_side_effects(probe, verdict, before, "the replay")


@pytest.mark.ahp(id="R-IDEM-10", section="11.3", level="MUST", interop=(9,),
                 title="A replay that differs only in transport headers (Accept, User-Agent) returns the stored result")
def test_replay_with_other_transport_headers(probe, verdict):
    thread, key = new_id(), new_id()
    document = p.package()
    first = require_success(probe.handoff(document, thread=thread, key=key), probe, "the first transfer")
    before = totals(probe)
    headers = probe.handoff_headers(thread=thread, key=key)
    headers["Accept"] = "application/json"
    headers["User-Agent"] = "synthetic-retry-client/2.0"
    exchange = probe.handoff(document, headers=headers)
    must(exchange.status != 409, "the fingerprint includes volatile transport fields (11.3)")
    second = require_success(exchange, probe, "the replay")
    must(second == first, "the replay got a different redirect URL")
    require_no_side_effects(probe, verdict, before, "the replay")


def _conflict(probe, verdict, first_doc, second_doc, *, second_thread=None, what):
    thread, key = new_id(), new_id()
    require_success(probe.handoff(first_doc, thread=thread, key=key), probe, "the first transfer")
    before = totals(probe)
    exchange = probe.handoff(second_doc, thread=second_thread or thread, key=key)
    require_exact(exchange, 409, what, "11.3")
    require_no_side_effects(probe, verdict, before, "the conflicting request")


@pytest.mark.ahp(id="R-IDEM-04", section="11.3", level="MUST", interop=(9,), matrix=("M04",),
                 title="Same key with a changed objective gives 409 and changes nothing")
def test_conflict_changed_objective(probe, verdict):
    _conflict(probe, verdict, p.package(), p.package(objective=p.OBJECTIVE + " Also check governing law."),
              what="the same key with a changed objective")


@pytest.mark.ahp(id="R-IDEM-05", section="11.3", level="MUST", interop=(9,),
                 title="Same key with an added resource gives 409 and changes nothing")
def test_conflict_added_resource(probe, verdict):
    _conflict(probe, verdict, p.package(), p.package(resources=[p.inline_text("extra.txt", "Synthetic extra.")]),
              what="the same key with an added resource")


@pytest.mark.ahp(id="R-IDEM-06", section="11.3", level="MUST", interop=(9,),
                 title="Same key on a different thread gives 409 (the thread ID is part of the fingerprint)")
def test_conflict_other_thread(probe, verdict):
    _conflict(probe, verdict, p.package(), p.package(), second_thread=new_id(),
              what="the same key with another thread ID")


def _variants():
    base = p.package(conversation=p.CONVERSATION, resources=[
        {"name": "a.txt", "description": None, "text": {"type": "inline_text", "mime_type": "text/plain", "data": "Synthetic A."}},
        p.inline_text("b.txt", "Synthetic B."),
    ])
    single = copy.deepcopy(base)
    first = single["context"]["conversation"][0]
    first["content"] = first["content"][0]
    unknown = copy.deepcopy(base)
    unknown["context"]["x-synthetic-extension"] = {"note": "unknown member"}
    reordered = copy.deepcopy(base)
    reordered["context"]["resources"].reverse()
    absent = copy.deepcopy(base)
    del absent["context"]["resources"][0]["description"]
    return base, {
        "key-order-and-whitespace": None,  # same object, serialized differently
        "content-single-instead-of-array": single,
        "added-unknown-member": unknown,
        "resources-reordered": reordered,
        "null-member-omitted": absent,
    }


@pytest.mark.ahp(id="R-IDEM-07", section="11.3", level="MUST", interop=(9,),
                 title="Same key with a semantically unchanged body: the target's choice between replay and 409")
@pytest.mark.parametrize("variant", list(_variants()[1]))
def test_semantically_equal_retry(probe, verdict, variant):
    base, variants = _variants()
    thread, key = new_id(), new_id()
    headers = probe.handoff_headers(thread=thread, key=key)
    first = require_success(probe.handoff(base, headers=headers), probe, "the first transfer")
    before = totals(probe)
    if variants[variant] is None:
        raw = json.dumps({"context": dict(reversed(list(base["context"].items())))}, indent=3).encode("utf-8")
        exchange = probe.handoff(raw=raw, headers=headers)
    else:
        exchange = probe.handoff(variants[variant], headers=headers)
    if exchange.status == 409:
        require_no_side_effects(probe, verdict, before, "the retry answered with 409")
        verdict.ambiguous("treated as a different request: 409")
        return
    second = require_success(exchange, probe, "the retry")
    must(second == first, "the retry was processed as a new transfer under the same key (different redirect URL)")
    require_no_side_effects(probe, verdict, before, "the retry")
    verdict.ambiguous("treated as the same request: original result returned")


@pytest.mark.ahp(id="R-IDEM-08", section="8.2", level="MUST", interop=(9,),
                 title="The same key in uppercase: the target's choice between same key, new key and rejection")
def test_uppercase_key(probe, verdict):
    thread, key = new_id(), new_id()
    first = require_success(probe.handoff(p.package(), thread=thread, key=key), probe, "the first transfer")
    exchange = probe.handoff(p.package(), thread=thread, key=key.upper())
    must(exchange.status is not None and exchange.status < 500, f"the uppercase key got {describe(exchange)}")
    if 400 <= exchange.status < 500:
        verdict.ambiguous(f"uppercase UUID rejected as not canonical: {exchange.status}")
        return
    second = require_success(exchange, probe, "the uppercase retry")
    count = transfers_in_thread(probe, "user_a", thread)
    if count is None:
        same = "same" if second == first else "a different"
        verdict.ambiguous(f"uppercase UUID accepted with {same} redirect URL (no inspection endpoint, "
                          "so it is unclear whether a second transfer was created)")
    elif count == 1 and second == first:
        verdict.ambiguous("uppercase UUID treated as the same key: original result returned")
    else:
        verdict.ambiguous("uppercase UUID treated as a different key: a second transfer was created")


@pytest.mark.ahp(id="R-IDEM-09", section="10", level="MUST",
                 title="The same key after a rejected attempt: the target's choice between processing and refusing")
def test_same_key_after_rejection(probe, verdict):
    thread, key = new_id(), new_id()
    broken = p.package(resources=[{"name": "x.pdf", "blob": {"type": "inline_blob", "mime_type": "application/pdf", "data": "not base64!"}}])
    first = probe.handoff(broken, thread=thread, key=key)
    require_rejected(first, verdict, 422, "the broken first attempt")
    verdict.warnings.clear()  # the status code of the first attempt is covered by R-RES-03
    exchange = probe.handoff(p.package(), thread=thread, key=key)
    must(exchange.status is not None and exchange.status < 500, f"the corrected retry got {describe(exchange)}")
    if exchange.status == 200:
        require_success(exchange, probe, "the corrected retry")
        verdict.ambiguous("the corrected request under the same key was processed (200)")
    else:
        verdict.ambiguous(f"the corrected request under the same key was refused ({exchange.status})")
