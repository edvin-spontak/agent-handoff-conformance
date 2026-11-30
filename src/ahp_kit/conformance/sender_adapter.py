"""How the sender suite drives a sender.

A sender under test is wrapped in a small adapter. The suite tells it where to
send (the misbehaving receiver), and the adapter reports what the sender did:
whether it considered the transfer successful and which URL, if any, it would
present to the user. ``ReferenceSenderAdapter`` wraps this kit's own sender;
another product implements the same three members.
"""

from __future__ import annotations

import ssl
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..receiver.store import Store
from ..sender import HandoffSender, Partner, SendError, SenderSettings


@dataclass(frozen=True)
class SenderOutcome:
    succeeded: bool
    presented_url: str | None  # the URL the sender would show or open; None when it refused
    error: str | None = None


class SenderAdapter(Protocol):
    name: str
    supports_restart: bool

    def send(self, *, discovery_origin: str, token: str, thread_id: str | None = None) -> SenderOutcome:
        """Hand one synthetic task to the receiver at ``discovery_origin``."""

    def crash_after_first_attempt_then_resume(self, *, discovery_origin: str, token: str) -> SenderOutcome:
        """Send, stop the process after the first failed attempt, restart and resume pending transfers."""


class _SimulatedCrash(Exception):
    pass


class ReferenceSenderAdapter:
    name = "reference sender"
    supports_restart = True

    def __init__(self, verify: ssl.SSLContext, *, faults: frozenset[str] = frozenset()) -> None:
        self._verify = verify
        self._faults = faults
        self._tmp = tempfile.TemporaryDirectory(prefix="ahp-sender-", ignore_cleanup_errors=True)
        self._count = 0

    def close(self) -> None:
        self._tmp.cleanup()

    def _sender(self, db: Path, discovery_origin: str, token: str, *, sleep=None) -> HandoffSender:
        settings = SenderSettings(
            client_id="kit-sender",
            client_origin="https://kit-sender.example",
            discovery_timeout=3.0,
            transfer_timeout=1.0,
            max_attempts=4,
            backoff_base=0.1,
            backoff_max=0.5,
            max_retry_after=5.0,
            verify=self._verify,
            faults=self._faults,
        )
        partner = Partner(
            name="target", discovery_origin=discovery_origin, token=token,
            client_id="fault-receiver", client_origin=discovery_origin,
            trusted_redirect_origins=(discovery_origin,),
        )
        kwargs = {"sleep": sleep} if sleep is not None else {}
        return HandoffSender(settings, {"target": partner}, Store(db), **kwargs)

    def _db(self) -> Path:
        self._count += 1
        return Path(self._tmp.name) / f"sender-{self._count}.sqlite3"

    def send(self, *, discovery_origin: str, token: str, thread_id: str | None = None) -> SenderOutcome:
        sender = self._sender(self._db(), discovery_origin, token)
        try:
            result = sender.send("target", objective="Synthetic sender test objective.", thread_id=thread_id)
        except SendError as exc:
            return SenderOutcome(False, None, exc.kind)
        return SenderOutcome(True, result.redirect_url)

    def crash_after_first_attempt_then_resume(self, *, discovery_origin: str, token: str) -> SenderOutcome:
        db = self._db()

        def crash(_seconds: float) -> None:
            raise _SimulatedCrash()

        try:
            self._sender(db, discovery_origin, token, sleep=crash).send("target", objective="Synthetic restart test.")
        except _SimulatedCrash:
            pass
        except SendError as exc:
            return SenderOutcome(False, None, exc.kind)
        results = self._sender(db, discovery_origin, token).resume_pending()
        if len(results) != 1:
            return SenderOutcome(False, None, f"expected one pending transfer, found {len(results)}")
        result = results[0]
        if isinstance(result, SendError):
            return SenderOutcome(False, None, result.kind)
        return SenderOutcome(True, result.redirect_url)
