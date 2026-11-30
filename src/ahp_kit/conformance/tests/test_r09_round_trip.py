"""Full round trip Alpha -> Beta -> Alpha -> Beta (section 14, 16.3 no. 11)."""

from __future__ import annotations

import pytest

from ahp_kit.conformance.plugin import must
from ahp_kit.sender import SendError


@pytest.mark.ahp(id="R-RT-01", section="14", level="MUST", interop=(11,), matrix=("M15",),
                 title="Alpha to Beta to Alpha and on to Beta again: one thread ID, a new key per transfer, "
                       "the same local task on both sides")
def test_round_trip(target, verdict):
    trip = target.round_trip
    if trip is None:
        pytest.skip("the target offers no way to make it send the task back")
    try:
        first = trip.start_in_alpha("Synthetic round trip, step 1: review test agreement A in Beta.")
        back = trip.return_from_beta(first.redirect_url, "Synthetic round trip, step 2: review done, continue drafting in Alpha.")
        again = trip.continue_from_alpha(back.redirect_url, "Synthetic round trip, step 3: check the new draft in Beta.")
    except SendError as exc:
        must(False, f"a transfer of the round trip failed: {exc}")
    must(back.thread_id == first.thread_id, "Beta did not reuse the original thread ID when it returned the task (14)")
    must(again.thread_id == first.thread_id, "Alpha did not reuse the thread ID for the next transfer (14)")
    keys = {first.idempotency_key, back.idempotency_key, again.idempotency_key}
    must(len(keys) == 3, "the three genuine transfers did not use three different idempotency keys (14)")
    beta = trip.beta_directions(first.thread_id)
    alpha = trip.alpha_directions(first.thread_id)
    must(beta == ["received", "sent", "received"], f"Beta did not keep the task in one local thread (saw {beta})")
    must(alpha == ["sent", "received", "sent"],
         f"Alpha did not resume its own local task when the task came back (saw {alpha})")
    verdict.note(f"Thread {first.thread_id}: Alpha to Beta with key {first.idempotency_key}, Beta to Alpha with key "
                 f"{back.idempotency_key}, Alpha to Beta with key {again.idempotency_key}.")
    if first.redirect_url == again.redirect_url:
        verdict.note("Beta returned the same continuation URL for the first and the third transfer.")
