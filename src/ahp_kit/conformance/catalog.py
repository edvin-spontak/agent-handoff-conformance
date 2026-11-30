"""The two test lists of the pinned specification, used for coverage in reports.

Labels are short quotations from the pinned documents (Apache-2.0):
spec section 16.3 and the practical test matrix in section 16 of the examples.
"""

from __future__ import annotations

INTEROP: dict[int, str] = {
    1: "authenticated and public discovery, as supported",
    2: "minimal handoff with an empty conversation and resource list",
    3: "multiple text messages using both single and array `content` forms",
    4: "inline text and valid/invalid inline base64 resources",
    5: "a resource carrying both text and blob representations",
    6: "authorized remote content, disallowed origins, redirects, timeouts, and size limits",
    7: "retry after an unknown outcome with the same key",
    8: "concurrent duplicate requests",
    9: "same-key/same-request replay and same-key/different-request conflict",
    10: "a new transfer on the same thread with a new key",
    11: "a full A to B to A round trip",
    12: "isolation of equal thread IDs and keys across users and deployments",
    13: "invalid client ID/origin assertions",
    14: "unsupported MCP content blocks",
    15: "unsafe redirect URLs",
}

MATRIX: dict[str, str] = {
    "M01": "Valid minimal package",
    "M02": "Same key and same request",
    "M03": "Two concurrent identical requests",
    "M04": "Same key and changed objective",
    "M05": "Same thread and new key",
    "M06": "Same thread string from another user",
    "M07": "Inline text",
    "M08": "Inline blob with invalid base64",
    "M09": "Remote URL redirects to a private address",
    "M10": "Remote response exceeds limit",
    "M11": "Unknown client origin",
    "M12": "Expired credential",
    "M13": "Unsupported MCP block",
    "M14": "Receiver returns untrusted redirect",
    "M15": "Alpha → Beta → Alpha",
}

LEVELS = ("MUST", "SHOULD", "RECOMMENDED", "MAY")
OUTCOMES = ("PASS", "FAIL", "WARN", "SKIP", "NOT-OBSERVABLE", "AMBIGUOUS", "ERROR")
