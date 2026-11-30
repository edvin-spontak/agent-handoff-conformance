"""Thread mapping (section 14).

A local thread is scoped by tenant, user, remote client ID, remote deployment
origin and the AHP thread ID. Equal thread strings from different users or
deployments therefore never merge. The same table holds sent and received
transfers, so a task that comes back from a partner resumes the local thread it
left from.
"""

from __future__ import annotations

import secrets
import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True)
class LocalThread:
    pk: int
    continuation_id: str
    created: bool


def find_or_create_thread(
    conn: sqlite3.Connection,
    *,
    tenant: str,
    user: str,
    remote_client_id: str,
    remote_origin: str,
    thread_id: str,
    now: float,
    any_user: bool = False,
) -> LocalThread:
    if any_user:  # deliberate defect "shared-threads": the user is left out of the lookup
        row = conn.execute(
            "SELECT pk, continuation_id FROM threads WHERE tenant = ? "
            "AND remote_client_id = ? AND remote_origin = ? AND thread_id = ?",
            (tenant, remote_client_id, remote_origin, thread_id),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT pk, continuation_id FROM threads WHERE tenant = ? AND user_id = ? "
            "AND remote_client_id = ? AND remote_origin = ? AND thread_id = ?",
            (tenant, user, remote_client_id, remote_origin, thread_id),
        ).fetchone()
    if row is not None:
        return LocalThread(row["pk"], row["continuation_id"], created=False)
    continuation_id = secrets.token_urlsafe(16)
    cursor = conn.execute(
        "INSERT INTO threads (continuation_id, tenant, user_id, remote_client_id, remote_origin, "
        "thread_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (continuation_id, tenant, user, remote_client_id, remote_origin, thread_id, now),
    )
    assert cursor.lastrowid is not None
    return LocalThread(cursor.lastrowid, continuation_id, created=True)
