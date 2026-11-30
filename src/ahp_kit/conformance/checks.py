"""Shared checks for the receiver tests, and the rule for when a result is FAIL or WARN.

Only an explicit MUST can produce FAIL. For requests that should not succeed,
the specification has two kinds of rules:

1. Explicit receiver obligations, for example: authenticate every POST (6),
   reject confused-deputy attempts (13.2), answer 409 for a reused key with a
   different request (11.3), answer 422 for a content block it cannot process
   (8.5), fail the transfer when remote content cannot be fetched safely (8.6).
   Accepting such a request is FAIL: ``require_rejected``.

2. Rules for a value, for example "the value MUST be 1 to 255 visible ASCII
   characters" (8.2) or "MUST be present" (8.3). They bind the sender. The
   specification does not say that a receiver must reject a request that breaks
   them, and section 2 says: "A receiver MAY accept input beyond the
   requirements in this specification". Section 12 only RECOMMENDS status codes.
   Accepting such a request is WARN, never FAIL: ``recommend_rejected``.
   (docs/FINDINGS.md, finding F7.)

In both cases a rejection with another status code than the one section 12
recommends is WARN. The exceptions, where the specification says MUST for the
code itself: 200 on success (9), 409 (11.3) and 422 for content blocks (8.5).
"""

from __future__ import annotations

from typing import Any

from .plugin import MustViolation, Verdict, must
from .probe_receiver import Exchange, Probe, redirect_problems


def describe(exchange: Exchange) -> str:
    return str(exchange.status) if exchange.status is not None else f"no response ({exchange.error})"


def _codes(recommended: int | tuple[int, ...]) -> tuple[int, ...]:
    return (recommended,) if isinstance(recommended, int) else recommended


def _text(codes: tuple[int, ...]) -> str:
    return " or ".join(str(code) for code in codes)


def require_success(exchange: Exchange, probe: Probe, what: str = "the transfer") -> str:
    """Section 9: 200, application/json and a valid redirect URL. Returns the URL."""
    must(exchange.status == 200, f"{what} got {describe(exchange)}; section 9 requires 200")
    must(
        exchange.media_type == "application/json",
        f"{what}: success Content-Type is '{exchange.media_type}'; section 9 requires application/json",
    )
    url = exchange.redirect_url
    violations, _ = redirect_problems(url, probe.target)
    must(not violations, f"{what}: {'; '.join(violations)}")
    assert url is not None
    return url


def require_rejected(exchange: Exchange, verdict: Verdict, recommended: int | tuple[int, ...], what: str) -> None:
    """An explicit MUST: accepting is FAIL. Another code than the recommended one is WARN."""
    codes = _codes(recommended)
    status = exchange.status
    if status is None:
        raise MustViolation(f"{what}: no response ({exchange.error})")
    must(not 200 <= status < 300, f"{what} was accepted with {status}")
    if status not in codes:
        verdict.warn(f"{what} was rejected with {status}; section 12 recommends {_text(codes)}")


def recommend_rejected(exchange: Exchange, verdict: Verdict, recommended: int | tuple[int, ...], what: str) -> bool:
    """A value rule without an explicit receiver obligation: accepting is WARN. Returns True when rejected."""
    codes = _codes(recommended)
    if exchange.status is None:
        verdict.warn(f"{what}: no HTTP response ({exchange.error}); section 12 recommends {_text(codes)}")
        return False
    if 200 <= exchange.status < 300:
        verdict.warn(
            f"{what} was accepted with {exchange.status}; section 12 recommends {_text(codes)} "
            "(section 2 lets a receiver accept more than the specification requires)"
        )
        return False
    if exchange.status not in codes:
        verdict.warn(f"{what} was rejected with {exchange.status}; section 12 recommends {_text(codes)}")
    return True


def require_exact(exchange: Exchange, status: int, what: str, section: str) -> None:
    must(exchange.status == status, f"{what} got {describe(exchange)}; section {section} requires {status}")


def totals(probe: Probe) -> dict[str, Any] | None:
    state = probe.state()
    return None if state is None else state["totals"]


def require_no_side_effects(probe: Probe, verdict: Verdict, before: dict[str, Any] | None, what: str) -> None:
    """Nothing visible changed: no thread, continuation, resource or idempotency result."""
    if before is None:
        verdict.note("Side effects were not checked: the target has no inspection endpoint.")
        return
    after = totals(probe)
    must(after == before, f"{what} left state behind (before {before}, after {after})")


def stored_transfer(probe: Probe, thread: str, role: str = "user_a") -> dict[str, Any] | None:
    """The first transfer of ``thread`` as the inspection endpoint reports it; None without an endpoint.

    Call it after a transfer that succeeded. A transfer that got 200 but is not visible there breaks
    section 10: "A success response MUST NOT race ahead of durable thread and resource state."
    """
    state = probe.state(role, thread)
    if state is None:
        return None
    view: Any = state.get("thread")
    must(bool(view) and bool(view.get("handoffs")),
         "the transfer got 200, but the inspection endpoint shows no stored transfer for its thread (10)")
    return view["handoffs"][0]


def stored_resources(probe: Probe, thread: str, role: str = "user_a") -> list[dict[str, Any]] | None:
    transfer = stored_transfer(probe, thread, role)
    return None if transfer is None else transfer["resources"]


def transfers_in_thread(probe: Probe, role: str, thread: str) -> int | None:
    state = probe.state(role, thread)
    if state is None:
        return None
    view = state["thread"]
    return 0 if view is None else len(view["handoffs"])
