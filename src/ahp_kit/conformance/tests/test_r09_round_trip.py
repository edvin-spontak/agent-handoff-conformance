"""Full round trip Alpha -> Beta -> Alpha (section 14, 16.3 no. 11)."""

from __future__ import annotations

import pytest

from ahp_kit.conformance.plugin import must
from ahp_kit.conformance.probe_receiver import new_id
from ahp_kit.sender import SendError


@pytest.mark.ahp(id="R-RT-01", section="14", level="MUST", interop=(11,), matrix=("M15",),
                 title="Alpha to Beta to Alpha: one thread ID, a new key per transfer, the same local task on both sides")
def test_round_trip(target, verdict):
    trip = target.round_trip
    if trip is None:
        pytest.skip("the target offers no way to make it send the task back")
    thread = new_id()
    try:
        first = trip.alpha_to_beta(thread, "Synthetic round trip, step 1: review test agreement A in Beta.")
        back = trip.beta_to_alpha(thread, "Synthetic round trip, step 2: the review is done, continue drafting in Alpha.")
        again = trip.alpha_to_beta(thread, "Synthetic round trip, step 3: check the new draft in Beta.")
    except SendError as exc:
        must(False, f"a transfer of the round trip failed: {exc}")
    must(first.thread_id == back.thread_id == again.thread_id == thread, "the thread ID changed during the round trip")
    keys = {first.idempotency_key, back.idempotency_key, again.idempotency_key}
    must(len(keys) == 3, "the three genuine transfers did not use three different idempotency keys (14)")
    beta = trip.beta_directions(thread)
    alpha = trip.alpha_directions(thread)
    must(beta == ["received", "sent", "received"],
         f"Beta did not keep the task in one local thread (saw {beta})")
    must(alpha == ["sent", "received", "sent"],
         f"Alpha did not resume its own local task when the task came back (saw {alpha})")
    if first.redirect_url == again.redirect_url:
        verdict.note("Beta returned the same continuation URL for the first and the third transfer.")
