"""The pinned AHP v1 documents. Must match SPEC_VERSION at the repository root (checked by a test)."""

from __future__ import annotations

import hashlib
import urllib.request
from pathlib import Path

SPEC_REPOSITORY = "https://github.com/DeepJudge-Agent-Handoff-Protocol/agenthandoffprotocol"
SPEC_COMMIT = "9c53aa5c24dfd293b7fef19effe3b399dd5a3524"
SPEC_COMMIT_DATE = "2026-08-13"
SPEC_STATUS = "Draft 1.0"
SPEC_FILE = "agent_handoff_protocol_spec.md"
EXAMPLES_FILE = "agent_handoff_protocol_examples.md"
SPEC_URL = f"{SPEC_REPOSITORY}/blob/{SPEC_COMMIT}/{SPEC_FILE}"
EXAMPLES_URL = f"{SPEC_REPOSITORY}/blob/{SPEC_COMMIT}/{EXAMPLES_FILE}"

# SHA-256 of each document at the pinned commit.
SPEC_FILES = {
    SPEC_FILE: "1eb6a59011c073849d6e816512725a703515afc0b80f8959a7607f66e5470b66",
    EXAMPLES_FILE: "c93542d280e0723fd465f7833809c58fb3377f72a1775c31084d487ca83bd92f",
    "README.md": "da210c08a37c79cc75b27f4aaa1d51476c6773c9a49055a9460fd63fcf130100",
}


def raw_url(name: str) -> str:
    path = SPEC_REPOSITORY.split("github.com/", 1)[1]
    return f"https://raw.githubusercontent.com/{path}/{SPEC_COMMIT}/{name}"


def load_pinned(name: str, local: Path | None = None) -> str:
    """Return a pinned document: from ``local`` if given, else downloaded. The SHA-256 must match."""
    data = local.read_bytes() if local else urllib.request.urlopen(raw_url(name), timeout=30).read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SPEC_FILES[name]:
        raise ValueError(f"{name} does not match the pinned commit (sha256 {digest})")
    return data.decode("utf-8")
