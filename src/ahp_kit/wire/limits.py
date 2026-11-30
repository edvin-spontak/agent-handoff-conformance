"""Protocol constants and ceilings from the pinned AHP v1 specification.

Section numbers refer to agent_handoff_protocol_spec.md at the commit in SPEC_VERSION.
"""

PROTOCOL_VERSION = "v1"  # 5.1: the discovery member that defines the version
MCP_SCHEMA_VERSION = "2025-11-25"  # 5.3: SamplingMessage is pinned to this MCP schema

WELL_KNOWN_PATH = "/.well-known/agent-handoff-spec.json"  # 7.2

MAX_RESOURCES = 5_000  # 8.6, 8.7: resources per transfer
MAX_INLINE_DATA_CHARS = 10_000_000  # 8.6, 8.7: characters in each inline `data` member
MAX_REMOTE_URL_CHARS = 2_083  # 8.6, 8.7: characters in each remote resource URL

CLIENT_ID_MAX_CHARS = 128  # 8.2
THREAD_ID_MAX_CHARS = 255  # 8.2
