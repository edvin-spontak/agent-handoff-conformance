"""SQLite storage of the reference receiver.

Durability: WAL journal with ``synchronous=FULL``, so a committed transaction is
on disk before the receiver answers ``200`` (sections 4 and 10). Every write
that belongs to one handoff happens in one transaction (section 15).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS idempotency (
    scope_hash       TEXT PRIMARY KEY,
    fingerprint      TEXT NOT NULL,
    state            TEXT NOT NULL CHECK (state IN ('pending', 'succeeded')),
    owner            TEXT,
    lease_expires_at REAL,
    response_json    TEXT,
    handoff_pk       INTEGER,
    created_at       REAL NOT NULL,
    completed_at     REAL
);

CREATE TABLE IF NOT EXISTS threads (
    pk               INTEGER PRIMARY KEY,
    continuation_id  TEXT NOT NULL UNIQUE,
    tenant           TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    remote_client_id TEXT NOT NULL,
    remote_origin    TEXT NOT NULL,
    thread_id        TEXT NOT NULL,
    created_at       REAL NOT NULL,
    UNIQUE (tenant, user_id, remote_client_id, remote_origin, thread_id)
);

CREATE TABLE IF NOT EXISTS handoffs (
    pk                INTEGER PRIMARY KEY,
    thread_pk         INTEGER NOT NULL REFERENCES threads(pk),
    direction         TEXT NOT NULL CHECK (direction IN ('received', 'sent')),
    objective         TEXT NOT NULL,
    conversation_json TEXT NOT NULL,
    created_at        REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS resources (
    pk           INTEGER PRIMARY KEY,
    handoff_pk   INTEGER NOT NULL REFERENCES handoffs(pk),
    position     INTEGER NOT NULL,
    name         TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description  TEXT,
    blob_mime    TEXT,
    blob_data    BLOB,
    blob_sha256  TEXT,
    text_mime    TEXT,
    text_data    TEXT,
    text_sha256  TEXT
);
"""


class Store:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def init(self) -> None:
        with closing(self.connect()) as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """``BEGIN IMMEDIATE`` transaction: one writer at a time, committed on success."""
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    @contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()
