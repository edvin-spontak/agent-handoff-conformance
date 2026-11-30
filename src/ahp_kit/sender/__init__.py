"""Reference AHP v1 sender: discovery, data minimization, durable outbox, retries, redirect checks."""

from .client import HandoffSender, Partner, SendError, SendResult, SenderSettings, parse_retry_after
from .discovery import DiscoveryError, discover_v1_endpoint
from .minimise import LocalMessage, minimise
from .outbox import Outbox

__all__ = [
    "DiscoveryError",
    "HandoffSender",
    "LocalMessage",
    "Outbox",
    "Partner",
    "SendError",
    "SendResult",
    "SenderSettings",
    "discover_v1_endpoint",
    "minimise",
    "parse_retry_after",
]
