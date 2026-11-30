"""The reference sender (sections 8, 9, 11, 13.6 and 14).

``HandoffSender.send`` does, in order:

1. build and validate the package (array content form, 8.5),
2. discover the partner's v1 endpoint (7),
3. store the transfer in the durable outbox with a new idempotency key (11.1, 15),
4. POST the stored bytes; after a timeout, a lost connection, 408, 429 or a
   transient 5xx it retries the *same bytes with the same key*, with bounded
   exponential backoff and jitter, honoring Retry-After (11.5),
5. accept only ``200`` with a valid ``redirect_url`` on an origin configured for
   that partner (9, 13.6); anything else is never presented to the user,
6. map the sent transfer to the local thread, so a task the partner sends back
   resumes the same local work (14).

``HandoffSender.send_back`` returns a task to the deployment it came from: it
looks up the local thread, and from it the original partner and thread ID (14).
"""

from __future__ import annotations

import email.utils
import json
import random
import sqlite3
import ssl
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, NoReturn

import httpx
from pydantic import ValidationError

from ..receiver.store import Store
from ..receiver.threads import find_or_create_thread
from ..wire.headers import (
    CLIENT_ID_HEADER,
    CLIENT_ORIGIN_HEADER,
    IDEMPOTENCY_KEY_HEADER,
    THREAD_ID_HEADER,
    HeaderError,
    validate_thread_id,
)
from ..wire.models import HandoffRequest, HandoffResponse
from ..wire.urls import URLRuleError, check_redirect_url, parse_origin
from .discovery import DiscoveryError, discover_v1_endpoint
from .outbox import Outbox, OutboxEntry

RETRYABLE = {408, 429}


@dataclass(frozen=True)
class Partner:
    """A receiving deployment this sender may hand tasks to, configured out of band."""

    name: str
    discovery_origin: str
    token: str = field(repr=False)  # credential for calling this partner on behalf of the local user
    client_id: str  # the partner's client ID, as it asserts when it sends to us
    client_origin: str  # the partner's deployment origin, as it asserts when it sends to us
    trusted_redirect_origins: tuple[str, ...] = ()
    trusted_endpoint_origins: tuple[str, ...] = ()

    def redirect_origins(self) -> set[str]:
        values = self.trusted_redirect_origins or (self.discovery_origin,)
        return {parse_origin(v).serialize() for v in values}


@dataclass(frozen=True)
class SenderSettings:
    client_id: str  # our client ID at the partners
    client_origin: str  # our deployment origin as we assert it
    tenant: str = "tenant-1"  # the local user this sender acts for
    user: str = "user-a"
    discovery_timeout: float = 10.0  # 15: reasonable starting points
    transfer_timeout: float = 30.0
    max_attempts: int = 5
    backoff_base: float = 0.5
    backoff_max: float = 8.0
    max_retry_after: float = 30.0
    verify: ssl.SSLContext | bool = True
    faults: frozenset[str] = frozenset()  # deliberate defects for the meta-test (receiver/faults.py)


class SendError(Exception):
    def __init__(self, kind: str, detail: str, *, status: int | None = None) -> None:
        super().__init__(f"{kind}: {detail}")
        self.kind = kind
        self.detail = detail
        self.status = status


@dataclass(frozen=True)
class SendResult:
    redirect_url: str
    thread_id: str
    idempotency_key: str
    attempts: int


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        moment = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, moment.timestamp() - time.time())


class HandoffSender:
    def __init__(
        self,
        settings: SenderSettings,
        partners: Mapping[str, Partner],
        store: Store,
        *,
        sleep: Callable[[float], None] = time.sleep,
        rng: Callable[[], float] = random.random,
    ) -> None:
        self.settings = settings
        self.partners = dict(partners)
        self.store = store
        store.init()
        self.outbox = Outbox(store)
        self._sleep = sleep
        self._rng = rng

    def _client(self, timeout: float) -> httpx.Client:
        return httpx.Client(verify=self.settings.verify, timeout=timeout, follow_redirects=False, trust_env=False)

    # --- public API ---------------------------------------------------------------------------

    def send(
        self,
        partner_name: str,
        *,
        objective: str,
        conversation: Sequence[dict[str, Any]] = (),
        resources: Sequence[dict[str, Any]] = (),
        thread_id: str | None = None,
    ) -> SendResult:
        partner = self.partners[partner_name]
        document = {"context": {"objective": objective, "conversation": list(conversation), "resources": list(resources)}}
        try:
            HandoffRequest.model_validate(document)
        except ValidationError as exc:
            raise SendError("invalid-package", f"the package breaks the v1 schema ({exc.error_count()} errors)") from None
        body = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:  # 8.2; checked before anything is sent
            thread_id = validate_thread_id(thread_id) if thread_id else str(uuid.uuid4())
        except HeaderError as exc:
            raise SendError("invalid-thread-id", exc.reason) from None
        with self._client(self.settings.discovery_timeout) as client:
            try:
                endpoint = discover_v1_endpoint(
                    client, origin=partner.discovery_origin, token=partner.token,
                    trusted_origins=partner.trusted_endpoint_origins,
                    accept_any_endpoint="sender-accepts-foreign-endpoint" in self.settings.faults,
                )
            except DiscoveryError as exc:
                raise SendError("discovery", str(exc)) from None
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, application/problem+json",
            THREAD_ID_HEADER: thread_id,
            CLIENT_ID_HEADER: self.settings.client_id,
            CLIENT_ORIGIN_HEADER: parse_origin(self.settings.client_origin).serialize(),
            IDEMPOTENCY_KEY_HEADER: str(uuid.uuid4()),
        }
        if "sender-reuses-key" in self.settings.faults:  # deliberate defect: one key for every transfer
            headers[IDEMPOTENCY_KEY_HEADER] = str(uuid.uuid5(uuid.NAMESPACE_URL, self.settings.client_origin))
        entry = self.outbox.add(
            partner=partner_name, endpoint=endpoint, thread_id=thread_id,
            idempotency_key=headers[IDEMPOTENCY_KEY_HEADER], headers=headers, body=body,
            objective=objective, conversation_json=json.dumps(list(conversation), ensure_ascii=False),
        )
        return self._deliver(entry)

    def send_back(
        self,
        continuation_id: str,
        *,
        objective: str,
        conversation: Sequence[dict[str, Any]] = (),
        resources: Sequence[dict[str, Any]] = (),
    ) -> SendResult:
        """Hand a local task on to the deployment on the other side of its thread (14).

        The local thread (found by the ID in this application's own continuation
        URL) records which client and deployment the task is shared with and under
        which thread ID. The transfer goes to that partner, reuses that thread ID
        and gets a new idempotency key.
        """
        with self.store.reader() as conn:
            row = conn.execute(
                "SELECT remote_client_id, remote_origin, thread_id FROM threads "
                "WHERE continuation_id = ? AND tenant = ? AND user_id = ?",
                (continuation_id, self.settings.tenant, self.settings.user),
            ).fetchone()
        if row is None:
            raise SendError("unknown-thread", "no local thread with this continuation for this user")
        for name, partner in self.partners.items():
            if (partner.client_id == row["remote_client_id"]
                    and parse_origin(partner.client_origin).serialize() == row["remote_origin"]):
                return self.send(name, objective=objective, conversation=conversation, resources=resources,
                                 thread_id=row["thread_id"])
        raise SendError("no-return-partner", "the deployment this thread is shared with is not a configured partner")

    def resume_pending(self) -> list[SendResult | SendError]:
        """After a restart: resend every unfinished transfer, same bytes, same key."""
        results: list[SendResult | SendError] = []
        for entry in self.outbox.pending():
            try:
                results.append(self._deliver(entry))
            except SendError as exc:
                results.append(exc)
        return results

    # --- delivery -------------------------------------------------------------------------------

    def _delay(self, attempt: int, retry_after: float | None) -> float:
        cap = min(self.settings.backoff_max, self.settings.backoff_base * 2 ** (attempt - 1))
        delay = self._rng() * cap  # "full jitter"
        if retry_after is not None:
            delay = max(delay, min(retry_after, self.settings.max_retry_after))
        return delay

    def _deliver(self, entry: OutboxEntry) -> SendResult:
        partner = self.partners[entry.partner]
        headers = {**entry.headers, "Authorization": f"Bearer {partner.token}"}
        if "sender-omits-client-origin" in self.settings.faults:
            del headers[CLIENT_ORIGIN_HEADER]  # deliberate defect
        attempt = entry.attempts
        with self._client(self.settings.transfer_timeout) as client:
            while True:
                attempt += 1
                self.outbox.count_attempt(entry.pk)
                retry_after: float | None = None
                if attempt > 1 and "sender-new-key-on-retry" in self.settings.faults:
                    headers = {**headers, IDEMPOTENCY_KEY_HEADER: str(uuid.uuid4())}
                try:
                    response = client.post(entry.endpoint, content=entry.body, headers=headers)
                except httpx.TransportError:  # timeout or lost connection: the outcome is unknown
                    response = None
                if response is not None:
                    if response.status_code == 200:
                        return self._accept(entry, partner, response, attempt)
                    if 200 <= response.status_code < 300:
                        self._fail(entry, "unsupported-success", f"status {response.status_code} instead of 200 (9)", response.status_code)
                    if response.status_code not in RETRYABLE and response.status_code < 500:
                        self._fail(entry, "rejected", f"the receiver rejected the transfer with {response.status_code}", response.status_code)
                    retry_after = parse_retry_after(response.headers.get("retry-after"))
                if attempt >= self.settings.max_attempts:
                    self._fail(entry, "gave-up", f"no success after {attempt} attempts")
                self._sleep(self._delay(attempt, retry_after))

    def _fail(self, entry: OutboxEntry, kind: str, detail: str, status: int | None = None) -> NoReturn:
        self.outbox.finish(entry.pk, error=kind)
        raise SendError(kind, detail, status=status)

    def _accept(self, entry: OutboxEntry, partner: Partner, response: httpx.Response, attempt: int) -> SendResult:
        try:
            redirect = HandoffResponse.model_validate(response.json()).redirect_url
        except (ValueError, ValidationError):
            self._fail(entry, "invalid-response", "the success response is not a valid HandoffResponse (9)")
        faults = self.settings.faults
        if "sender-skips-url-check" not in faults:  # skipping it is a deliberate defect
            try:
                checked = check_redirect_url(redirect)
            except URLRuleError as exc:
                self._fail(entry, "unsafe-redirect", f"redirect_url rejected: {exc} (9, 13.6)")
            if checked.origin.serialize() not in partner.redirect_origins() and "sender-trusts-any-redirect" not in faults:
                self._fail(entry, "unsafe-redirect", "redirect_url is on an origin not configured for this partner (9, 13.6)")
        with self.store.transaction() as conn:  # the outcome and the thread mapping become durable together
            self.outbox.finish(entry.pk, redirect_url=redirect, conn=conn)
            self._record_sent(conn, entry, partner)
        return SendResult(redirect, entry.thread_id, entry.idempotency_key, attempt)

    def _record_sent(self, conn: sqlite3.Connection, entry: OutboxEntry, partner: Partner) -> None:
        """Map the sent transfer to the local thread (14), next to received ones."""
        thread = find_or_create_thread(
            conn, tenant=self.settings.tenant, user=self.settings.user,
            remote_client_id=partner.client_id,
            remote_origin=parse_origin(partner.client_origin).serialize(),
            thread_id=entry.thread_id, now=time.time(),
        )
        conn.execute(
            "INSERT INTO handoffs (thread_pk, direction, objective, conversation_json, created_at) "
            "VALUES (?, 'sent', ?, ?, ?)",
            (thread.pk, entry.objective, entry.conversation_json, time.time()),
        )
