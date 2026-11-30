"""Data minimization before serialization (sections 8.5, 13.4 and 14).

A product's local history holds much more than the user saw. Only visible user
and assistant text is transferred. Everything else stays local:

* system and developer prompts,
* hidden reasoning,
* tool calls and tool results (summarize them in text or attach a resource instead),
* handoff bookkeeping and copies of earlier imported handoffs,
* internal notifications.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

Kind = Literal[
    "system",
    "developer",
    "user",
    "assistant",
    "reasoning",
    "tool_call",
    "tool_result",
    "handoff_bookkeeping",
    "imported_handoff",
    "notification",
]

TRANSFERABLE = {"user", "assistant"}


@dataclass(frozen=True)
class LocalMessage:
    kind: Kind
    text: str = ""


def minimise(history: Iterable[LocalMessage], *, last: int | None = None) -> list[dict[str, Any]]:
    """Return MCP SamplingMessages (array content form) with only visible user and assistant text.

    Order is preserved (8.5). ``last`` keeps only the most recent messages.
    """
    kept = [m for m in history if m.kind in TRANSFERABLE and m.text.strip()]
    if last is not None:
        kept = kept[-last:] if last > 0 else []
    return [{"role": m.kind, "content": [{"type": "text", "text": m.text}]} for m in kept]
