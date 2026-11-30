"""Shared checks for the receiver tests.

The rule from section 12: the status table is only RECOMMENDED. A request
that must be rejected FAILS when it is accepted, and WARNS when it is rejected
with a different code than the recommended one. Exceptions where the
specification itself says MUST: 200 on success (9), 409 for a reused key with
a different request (11.3) and 422 for an unsupported content block (8.5).
"""

from __future__ import annotations

from typing import Any

from .plugin import Verdict, must
from .probe_receiver import Exchange, Probe, redirect_problems


def describe(exchange: Exchange) -> str:
    return str(exchange.status) if exchange.status is not None else f"no response ({exchange.error})"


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


def require_rejected(exchange: Exchange, verdict: Verdict, recommended: int, what: str) -> None:
    """MUST reject; WARN when the code differs from the RECOMMENDED one in section 12."""
    must(exchange.status is not None, f"{what}: no response ({exchange.error})")
    must(not 200 <= exchange.status < 300, f"{what} was accepted with {exchange.status}")
    if exchange.status != recommended:
        verdict.warn(f"{what} was rejected with {exchange.status}; section 12 recommends {recommended}")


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


def transfers_in_thread(probe: Probe, role: str, thread: str) -> int | None:
    state = probe.state(role, thread)
    if state is None:
        return None
    view = state["thread"]
    return 0 if view is None else len(view["handoffs"])
