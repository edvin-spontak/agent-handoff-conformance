"""Units of the reference sender: minimization, Retry-After, outbox, backoff."""

from __future__ import annotations

import email.utils
import time

import pytest

from ahp_kit.receiver.store import Store
from ahp_kit.sender import HandoffSender, LocalMessage, Outbox, Partner, SenderSettings, minimise, parse_retry_after


def test_minimise_keeps_only_visible_user_and_assistant_text():
    history = [
        LocalMessage("system", "Private policy text."),
        LocalMessage("user", "Compare the termination rights."),
        LocalMessage("reasoning", "Hidden chain of thought."),
        LocalMessage("tool_call", "search(token=secret)"),
        LocalMessage("tool_result", "internal index ids"),
        LocalMessage("assistant", "Agreement A looks broadest."),
        LocalMessage("handoff_bookkeeping", "Handoff received from Beta."),
        LocalMessage("imported_handoff", "Copy of an earlier imported transcript."),
        LocalMessage("notification", "Index rebuilt."),
        LocalMessage("developer", "Developer prompt."),
        LocalMessage("user", "Please verify that limitation in Beta."),
    ]
    out = minimise(history)
    assert [m["role"] for m in out] == ["user", "assistant", "user"]
    assert all(isinstance(m["content"], list) for m in out)
    text = " ".join(b["text"] for m in out for b in m["content"])
    for leaked in ("policy", "chain of thought", "secret", "index", "Handoff received", "earlier imported", "Developer"):
        assert leaked not in text
    assert minimise(history, last=1) == out[-1:]


def test_parse_retry_after():
    assert parse_retry_after("3") == 3.0
    assert parse_retry_after(None) is None
    assert parse_retry_after("soon") is None
    future = email.utils.formatdate(time.time() + 60, usegmt=True)
    assert 50 < parse_retry_after(future) <= 60


def test_outbox_refuses_credentials(tmp_path):
    outbox = Outbox(Store(tmp_path / "s.sqlite3"))
    with pytest.raises(ValueError):
        outbox.add(partner="p", endpoint="https://b.example/h", thread_id="t", idempotency_key="k",
                   headers={"Authorization": "Bearer x"}, body=b"{}", objective="o", conversation_json="[]")


def test_backoff_is_bounded_and_honors_retry_after(tmp_path):
    settings = SenderSettings(client_id="a", client_origin="https://a.example", backoff_base=0.5, backoff_max=4.0,
                              max_retry_after=10.0)
    partner = Partner(name="b", discovery_origin="https://b.example", token="t", client_id="b",
                      client_origin="https://b.example")
    sender = HandoffSender(settings, {"b": partner}, Store(tmp_path / "s.sqlite3"), rng=lambda: 1.0)
    assert sender._delay(1, None) == 0.5
    assert sender._delay(10, None) == 4.0  # capped
    assert sender._delay(1, 3.0) == 3.0  # Retry-After wins when longer
    assert sender._delay(1, 60.0) == 10.0  # but is capped too
