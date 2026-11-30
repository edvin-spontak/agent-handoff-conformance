"""Receiver requirements that cannot be checked from outside.

Each entry is reported as NOT-OBSERVABLE with the reason, so the list is part
of every report. Operators can check these by review or with access to the
receiver's internals.
"""

from __future__ import annotations

import pytest

ENTRIES = [
    ("N-01", "10", "MUST", "A success response does not race ahead of durable thread and resource state",
     "durability before the 200 can only be shown by crashing the receiver at the right moment"),
    ("N-02", "11.4", "MUST", "Successful idempotency results are retained for at least 24 hours",
     "a test run would have to wait 24 hours; the retention policy must be documented instead"),
    ("N-03", "13.7", "SHOULD", "Ordinary logs contain no objectives, transcripts, filenames, tokens or signed URLs",
     "logs are internal to the receiver"),
    ("N-04", "8.4", "MUST", "The objective reaches the agent as user-authorized task input below system instructions",
     "how the receiver builds its prompt is internal"),
    ("N-05", "13.3", "MUST", "Transferred text and bytes are never treated as receiver system or developer instructions",
     "prompt construction and agent behaviour are internal"),
    ("N-06", "13.6", "MUST", "The continuation endpoint cannot be used as an open redirect",
     "the continuation URL format is receiver-specific and opaque to senders (9)"),
    ("N-07", "8.6", "MUST", "Resource names are sanitized and directory traversal components are not honored",
     "only the receiver's storage and UI show what happens to a name"),
    ("N-08", "9", "MUST", "The redirect URL identifies a continuation only the target user can open",
     "opening it needs the user's own interactive session at the receiver"),
    ("N-09", "10", "MUST", "The receiver applies its own authorization, compliance, retention and agent policies",
     "policies are internal"),
    ("N-10", "13.8", "MUST", "Deleting a user or tenant leaves no accessible orphaned handoff resources",
     "the suite cannot delete users at the target"),
]


PARAMS = [
    pytest.param(reason, id=test_id, marks=pytest.mark.ahp(id=test_id, section=section, level=level, title=title))
    for test_id, section, level, title, reason in ENTRIES
]


@pytest.mark.parametrize("reason", PARAMS)
def test_not_observable(reason, verdict):
    verdict.not_observable(reason)
