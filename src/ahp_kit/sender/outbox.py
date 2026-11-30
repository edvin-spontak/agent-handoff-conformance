"""Durable outbox of the reference sender (sections 11.1, 11.5 and 15).

Before the first POST, the sender stores the endpoint, thread ID, idempotency
key, handoff headers and the exact request body bytes. After a crash or restart
it can resend the same bytes with the same key.

Section 15 lists what a sender SHOULD persist but not the body, while the retry
in 11.5 needs it. That gap is GitHub issue #3 of the specification repository.
This outbox keeps the body. Credentials are not stored: the Authorization
header is added at send time from the partner configuration.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass

from ..receiver.store import Store

SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    pk              INTEGER PRIMARY KEY,
    partner         TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    thread_id       TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    headers_json    TEXT NOT NULL,
    body            BLOB NOT NULL,
    body_sha256     TEXT NOT NULL,
    objective       TEXT NOT NULL,
    conversation_json TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('pending', 'succeeded', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    redirect_url    TEXT,
    error           TEXT,
    created_at      REAL NOT NULL,
    updated_at      REAL NOT NULL
);
"""


@dataclass(frozen=True)
class OutboxEntry:
    pk: int
    partner: str
    endpoint: str
    thread_id: str
    idempotency_key: str
    headers: dict[str, str]
    body: bytes
    objective: str
    conversation_json: str
    attempts: int


def _entry(row: sqlite3.Row) -> OutboxEntry:
    return OutboxEntry(
        pk=row["pk"],
        partner=row["partner"],
        endpoint=row["endpoint"],
        thread_id=row["thread_id"],
        idempotency_key=row["idempotency_key"],
        headers=json.loads(row["headers_json"]),
        body=bytes(row["body"]),
        objective=row["objective"],
        conversation_json=row["conversation_json"],
        attempts=row["attempts"],
    )


class Outbox:
    def __init__(self, store: Store) -> None:
        self.store = store
        with closing(store.connect()) as conn:
            conn.executescript(SCHEMA)

    def add(
        self,
        *,
        partner: str,
        endpoint: str,
        thread_id: str,
        idempotency_key: str,
        headers: dict[str, str],
        body: bytes,
        objective: str,
        conversation_json: str,
    ) -> OutboxEntry:
        if any(name.lower() == "authorization" for name in headers):
            raise ValueError("credentials must not be stored in the outbox")
        now = time.time()
        with self.store.transaction() as conn:
            cursor = conn.execute(
                "INSERT INTO outbox (partner, endpoint, thread_id, idempotency_key, headers_json, body, body_sha256, "
                "objective, conversation_json, state, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
                (partner, endpoint, thread_id, idempotency_key, json.dumps(headers), body,
                 hashlib.sha256(body).hexdigest(), objective, conversation_json, now, now),
            )
            row = conn.execute("SELECT * FROM outbox WHERE pk = ?", (cursor.lastrowid,)).fetchone()
        return _entry(row)

    def count_attempt(self, pk: int) -> None:
        with self.store.transaction() as conn:
            conn.execute("UPDATE outbox SET attempts = attempts + 1, updated_at = ? WHERE pk = ?", (time.time(), pk))

    def finish(
        self,
        pk: int,
        *,
        redirect_url: str | None = None,
        error: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Record the outcome. With ``conn`` the update joins the caller's transaction."""
        state = "succeeded" if redirect_url is not None else "failed"
        statement = "UPDATE outbox SET state = ?, redirect_url = ?, error = ?, updated_at = ? WHERE pk = ?"
        values = (state, redirect_url, error, time.time(), pk)
        if conn is not None:
            conn.execute(statement, values)
            return
        with self.store.transaction() as own:
            own.execute(statement, values)

    def pending(self) -> list[OutboxEntry]:
        with self.store.reader() as conn:
            return [_entry(r) for r in conn.execute("SELECT * FROM outbox WHERE state = 'pending' ORDER BY pk")]
