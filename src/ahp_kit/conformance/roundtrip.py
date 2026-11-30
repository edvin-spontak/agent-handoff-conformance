"""A full Alpha to Beta to Alpha round trip between two reference deployments (16.3 no. 11).

Alpha is a second instance of the reference application (receiver plus
sender) next to the target Beta. The round trip needs Beta to send the task
back, which a black-box suite cannot trigger in a foreign product, so this test
runs only when the target offers such a driver.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..receiver.store import Store
from ..sender import HandoffSender, SendResult


def thread_directions(store: Store, *, tenant: str, user: str, remote_client_id: str, remote_origin: str,
                      thread_id: str) -> list[str]:
    with store.reader() as conn:
        row = conn.execute(
            "SELECT pk FROM threads WHERE tenant = ? AND user_id = ? AND remote_client_id = ? "
            "AND remote_origin = ? AND thread_id = ?",
            (tenant, user, remote_client_id, remote_origin, thread_id),
        ).fetchone()
        if row is None:
            return []
        return [r["direction"] for r in conn.execute("SELECT direction FROM handoffs WHERE thread_pk = ? ORDER BY pk", (row["pk"],))]


@dataclass
class RoundTrip:
    alpha_sender: HandoffSender  # Alpha's sender, partner "beta"
    beta_sender: HandoffSender  # the target's sender, partner "alpha"
    alpha_store: Store
    beta_store: Store
    alpha_client_id: str
    alpha_client_origin: str  # as Alpha asserts it at Beta
    beta_client_id: str
    beta_client_origin: str  # as Beta asserts it at Alpha

    def alpha_to_beta(self, thread_id: str, objective: str) -> SendResult:
        return self.alpha_sender.send("beta", objective=objective, thread_id=thread_id,
                                      conversation=[{"role": "user", "content": [{"type": "text", "text": objective}]}])

    def beta_to_alpha(self, thread_id: str, objective: str) -> SendResult:
        return self.beta_sender.send("alpha", objective=objective, thread_id=thread_id,
                                     conversation=[{"role": "assistant", "content": [{"type": "text", "text": objective}]}])

    def alpha_directions(self, thread_id: str) -> list[str]:
        return thread_directions(self.alpha_store, tenant="tenant-1", user="user-a",
                                 remote_client_id=self.beta_client_id, remote_origin=self.beta_client_origin,
                                 thread_id=thread_id)

    def beta_directions(self, thread_id: str) -> list[str]:
        return thread_directions(self.beta_store, tenant="tenant-1", user="user-a",
                                 remote_client_id=self.alpha_client_id, remote_origin=self.alpha_client_origin,
                                 thread_id=thread_id)
