"""A full Alpha to Beta to Alpha round trip between two reference deployments (16.3 no. 11).

Alpha is a second instance of the reference application (receiver plus
sender) next to the target Beta. The round trip needs Beta to send the task
back, which a black-box suite cannot trigger in a foreign product, so this test
runs only when the target offers such a driver.

The test passes no thread ID around. Alpha creates it for the new task; for
each later transfer the sending application finds the thread and the partner in
its own records (``HandoffSender.send_back``), starting from the continuation
the user has open there.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..receiver import continuation_id_from_url
from ..receiver.store import Store
from ..sender import HandoffSender, SendResult


def thread_directions(store: Store, *, tenant: str, user: str, remote_client_id: str, remote_origin: str,
                      thread_id: str) -> list[str]:
    """The transfers of one local thread in order: 'sent' or 'received'."""
    with store.reader() as conn:
        row = conn.execute(
            "SELECT pk FROM threads WHERE tenant = ? AND user_id = ? AND remote_client_id = ? "
            "AND remote_origin = ? AND thread_id = ?",
            (tenant, user, remote_client_id, remote_origin, thread_id),
        ).fetchone()
        if row is None:
            return []
        return [r["direction"] for r in conn.execute("SELECT direction FROM handoffs WHERE thread_pk = ? ORDER BY pk", (row["pk"],))]


def _message(role: str, text: str) -> list[dict]:
    return [{"role": role, "content": [{"type": "text", "text": text}]}]


@dataclass
class RoundTrip:
    alpha_sender: HandoffSender  # Alpha's sender; its partner "beta" is the target
    beta_sender: HandoffSender  # the target's sender; its partner "alpha"
    alpha_store: Store
    beta_store: Store
    alpha_client_id: str
    alpha_client_origin: str  # as Alpha asserts it at Beta
    beta_client_id: str
    beta_client_origin: str  # as Beta asserts it at Alpha
    tenant: str = "tenant-1"
    user: str = "user-a"

    def start_in_alpha(self, objective: str) -> SendResult:
        """A new task: Alpha generates the thread ID and hands the task to Beta."""
        return self.alpha_sender.send("beta", objective=objective, conversation=_message("user", objective))

    def return_from_beta(self, beta_redirect_url: str, objective: str) -> SendResult:
        """The user has the Beta continuation open and sends the task back."""
        return self.beta_sender.send_back(continuation_id_from_url(beta_redirect_url), objective=objective,
                                          conversation=_message("assistant", objective))

    def continue_from_alpha(self, alpha_redirect_url: str, objective: str) -> SendResult:
        """The user has the Alpha continuation open and hands the task to Beta again."""
        return self.alpha_sender.send_back(continuation_id_from_url(alpha_redirect_url), objective=objective,
                                           conversation=_message("user", objective))

    def alpha_directions(self, thread_id: str) -> list[str]:
        return thread_directions(self.alpha_store, tenant=self.tenant, user=self.user,
                                 remote_client_id=self.beta_client_id, remote_origin=self.beta_client_origin,
                                 thread_id=thread_id)

    def beta_directions(self, thread_id: str) -> list[str]:
        return thread_directions(self.beta_store, tenant=self.tenant, user=self.user,
                                 remote_client_id=self.alpha_client_id, remote_origin=self.alpha_client_origin,
                                 thread_id=thread_id)
