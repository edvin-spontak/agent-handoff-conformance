"""Threads and isolation (sections 11.2, 13.2 and 14, 16.3 nos. 10 and 12)."""

from __future__ import annotations

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import require_success, transfers_in_thread
from ahp_kit.conformance.plugin import must
from ahp_kit.conformance.probe_receiver import new_id


def _need(target, role):
    if target.identity(role) is None:
        pytest.skip(f"the target configuration has no [{role}] identity")


@pytest.mark.ahp(id="R-THR-01", section="14", level="MUST", interop=(10,), matrix=("M05",),
                 title="A new transfer on the same thread with a new key resumes the scoped thread")
def test_same_thread_new_key(probe, verdict):
    thread = new_id()
    require_success(probe.handoff(p.package(objective="Synthetic first transfer."), thread=thread), probe, "the first transfer")
    require_success(probe.handoff(p.package(objective="Synthetic second transfer."), thread=thread), probe, "the second transfer")
    count = transfers_in_thread(probe, "user_a", thread)
    if count is None:
        verdict.not_observable("both transfers succeeded; whether they share one local thread needs the inspection endpoint")
    must(count == 2, f"expected two transfers in one local thread, found {count}")


def _separate(probe, verdict, url_a, url_b, role_b, thread, what):
    if probe.can_inspect:
        count_a = transfers_in_thread(probe, "user_a", thread)
        count_b = transfers_in_thread(probe, role_b, thread)
        must(count_a == 1 and count_b == 1, f"{what}: transfers merged (user A sees {count_a}, the other sees {count_b})")
    elif url_a == url_b:
        verdict.ambiguous(f"{what}: both got the same redirect URL; without an inspection endpoint it is unclear whether they merged")
    else:
        verdict.note(f"{what}: different redirect URLs; separation was judged from the URLs only")


@pytest.mark.ahp(id="R-ISO-01", section="14", level="MUST", interop=(12,), matrix=("M06",),
                 title="The same thread ID from another user gives a separate task")
def test_other_user_same_thread(probe, verdict, target):
    _need(target, "user_b")
    thread = new_id()
    url_a = require_success(probe.handoff(p.package(objective="Synthetic task of user A."), thread=thread), probe)
    url_b = require_success(probe.handoff(p.package(objective="Synthetic task of user B."), role="user_b", thread=thread), probe)
    _separate(probe, verdict, url_a, url_b, "user_b", thread, "same thread ID, two users")


@pytest.mark.ahp(id="R-ISO-02", section="11.2", level="MUST", interop=(12,),
                 title="Another user's identical request with the same key and thread gets its own result")
def test_other_user_same_key_same_body(probe, verdict, target):
    _need(target, "user_b")
    thread, key = new_id(), new_id()
    document = p.package()
    url_a = require_success(probe.handoff(document, thread=thread, key=key), probe)
    url_b = require_success(probe.handoff(document, role="user_b", thread=thread, key=key), probe)
    _separate(probe, verdict, url_a, url_b, "user_b", thread, "same key and thread, two users")


@pytest.mark.ahp(id="R-ISO-03", section="11.2", level="MUST", interop=(12,),
                 title="Another user's different request with the same key is not a conflict")
def test_other_user_same_key_other_body(probe, verdict, target):
    _need(target, "user_b")
    thread, key = new_id(), new_id()
    url_a = require_success(probe.handoff(p.package(objective="Synthetic A."), thread=thread, key=key), probe)
    exchange = probe.handoff(p.package(objective="Synthetic B."), role="user_b", thread=thread, key=key)
    must(exchange.status != 409, "user B got 409: the idempotency key is not scoped by user (section 11.2)")
    url_b = require_success(exchange, probe, "user B's transfer")
    _separate(probe, verdict, url_a, url_b, "user_b", thread, "same key, two users, different bodies")


@pytest.mark.ahp(id="R-ISO-04", section="14", level="MUST", interop=(12,),
                 title="The same thread ID from another client deployment never merges: separate task or 409")
def test_other_deployment_same_thread(probe, verdict, target):
    _need(target, "second_client")
    thread = new_id()
    url_a = require_success(probe.handoff(p.package(objective="Synthetic via client A."), thread=thread), probe)
    exchange = probe.handoff(p.package(objective="Synthetic via client X."), role="second_client", thread=thread)
    if exchange.status == 409:
        # Section 12 lists 409 for "wrong return deployment, or incompatible thread ownership".
        count_a = transfers_in_thread(probe, "user_a", thread)
        must(count_a in (None, 1), f"the first client's thread changed although the second got 409 ({count_a})")
        verdict.ambiguous("the thread ID already used by another deployment was refused with 409")
        return
    url_x = require_success(exchange, probe, "the second deployment's transfer")
    _separate(probe, verdict, url_a, url_x, "second_client", thread, "same thread ID, two deployments")
    verdict.ambiguous("the thread ID already used by another deployment got a separate task (200)")


@pytest.mark.ahp(id="R-ISO-05", section="11.2", level="MUST", interop=(12,),
                 title="Another deployment's different request with the same key is not a conflict")
def test_other_deployment_same_key(probe, verdict, target):
    _need(target, "second_client")
    # Different thread IDs, so that a 409 can only come from the idempotency key.
    thread_a, thread_x, key = new_id(), new_id(), new_id()
    require_success(probe.handoff(p.package(objective="Synthetic A."), thread=thread_a, key=key), probe)
    exchange = probe.handoff(p.package(objective="Synthetic X."), role="second_client", thread=thread_x, key=key)
    must(exchange.status != 409, "the second client got 409: the key is not scoped by client and origin (11.2)")
    require_success(exchange, probe, "the second client's transfer")
    count_x = transfers_in_thread(probe, "second_client", thread_x)
    must(count_x in (None, 1), f"the second client's transfer was not stored as its own ({count_x})")
