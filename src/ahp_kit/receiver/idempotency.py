"""Scoped, concurrency-safe idempotency (sections 10 and 11.2 to 11.4).

How it works, in plain terms:

1. The scope (11.2) is hashed into ``scope_hash``. It contains the receiver
   deployment, tenant, user, authenticated credential, client ID, client origin
   and the idempotency key, so equal keys from different users or clients
   never meet.
2. The first request inserts a ``pending`` row. The primary key on
   ``scope_hash`` guarantees that only one request can own a scope.
3. Duplicates that arrive while the row is pending wait. Once the owner has
   committed, they get the stored response (11.4). If the owner fails, its row
   is deleted (10: a failed handoff leaves no success), and a waiting request
   takes over.
4. The owner flips the row to ``succeeded`` in the same transaction that stores
   the continuation, so both become visible together (10, step 10).
5. A stored result with a different fingerprint gives ``409`` (11.3).
6. A pending row whose lease expired (owner crashed) can be taken over.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any, TypeVar

from ..wire.fingerprint import canonical_json
from .store import Store

T = TypeVar("T")


@dataclass(frozen=True)
class Scope:
    deployment: str
    tenant: str
    user: str
    credential_id: str
    client_id: str
    client_origin: str
    key: str

    def digest(self) -> str:
        return hashlib.sha256(canonical_json(asdict(self))).hexdigest()


class IdempotencyConflict(Exception):
    """Same scoped key, different request fingerprint (11.3)."""


class IdempotencyBusy(Exception):
    """Another request with the same key is still in flight after the wait limit."""


class _LostOwnership(Exception):
    pass


@dataclass(frozen=True)
class Outcome:
    response: dict[str, Any]
    replayed: bool


def _claim(store: Store, scope_hash: str, fingerprint: str, owner: str, lease: float) -> Outcome | str:
    """One attempt to own the scope. Returns an Outcome (replay), 'claimed' or 'wait'."""
    now = time.time()
    with store.transaction() as conn:
        row = conn.execute(
            "SELECT fingerprint, state, lease_expires_at, response_json FROM idempotency WHERE scope_hash = ?",
            (scope_hash,),
        ).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO idempotency (scope_hash, fingerprint, state, owner, lease_expires_at, created_at) "
                "VALUES (?, ?, 'pending', ?, ?, ?)",
                (scope_hash, fingerprint, owner, now + lease, now),
            )
            return "claimed"
        if row["state"] == "succeeded":
            if row["fingerprint"] != fingerprint:
                raise IdempotencyConflict()
            return Outcome(json.loads(row["response_json"]), replayed=True)
        if row["lease_expires_at"] is not None and row["lease_expires_at"] < now:
            conn.execute(
                "UPDATE idempotency SET fingerprint = ?, owner = ?, lease_expires_at = ? WHERE scope_hash = ?",
                (fingerprint, owner, now + lease, scope_hash),
            )
            return "claimed"
        return "wait"


def _release(store: Store, scope_hash: str, owner: str) -> None:
    with store.transaction() as conn:
        conn.execute(
            "DELETE FROM idempotency WHERE scope_hash = ? AND owner = ? AND state = 'pending'",
            (scope_hash, owner),
        )


def run_once(
    store: Store,
    scope: Scope,
    fingerprint: str,
    *,
    prepare: Callable[[], T],
    commit: Callable[[sqlite3.Connection, T], tuple[dict[str, Any], int]],
    wait_seconds: float,
    lease_seconds: float,
    poll_seconds: float = 0.02,
) -> Outcome:
    """Run ``prepare`` and ``commit`` at most once per scope and return the response.

    ``prepare`` runs outside any database transaction (for example remote
    downloads). ``commit`` runs inside the final transaction and returns the
    success response and the stored handoff's primary key.
    """
    scope_hash = scope.digest()
    deadline = time.monotonic() + wait_seconds
    while True:
        owner = secrets.token_hex(16)
        state = _claim(store, scope_hash, fingerprint, owner, lease_seconds)
        if isinstance(state, Outcome):
            return state
        if state == "wait":
            if time.monotonic() > deadline:
                raise IdempotencyBusy()
            time.sleep(poll_seconds)
            continue
        try:
            prepared = prepare()
            with store.transaction() as conn:
                row = conn.execute(
                    "SELECT owner, state FROM idempotency WHERE scope_hash = ?", (scope_hash,)
                ).fetchone()
                if row is None or row["owner"] != owner or row["state"] != "pending":
                    raise _LostOwnership()
                response, handoff_pk = commit(conn, prepared)
                conn.execute(
                    "UPDATE idempotency SET state = 'succeeded', owner = NULL, lease_expires_at = NULL, "
                    "response_json = ?, handoff_pk = ?, completed_at = ? WHERE scope_hash = ?",
                    (json.dumps(response), handoff_pk, time.time(), scope_hash),
                )
            return Outcome(response, replayed=False)
        except _LostOwnership:
            continue  # someone else took over after our lease expired; ask again
        except BaseException:
            _release(store, scope_hash, owner)
            raise
