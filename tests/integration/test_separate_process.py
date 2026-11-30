"""The kit used the way a third party would use it.

The reference receiver runs as a separate process (``ahp serve``). The suite
knows it only through a TOML file, environment variables and HTTPS, and brings
its own resource servers. Then ``ahp send`` hands a task to the same receiver.
"""

from __future__ import annotations

import json
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from ahp_kit import cli
from ahp_kit.conformance.runner import main as conformance_main
from ahp_kit.devtls import DevCA

TOKENS = {
    "IT_TOKEN_USER_A": "integration-test-token-user-a",
    "IT_TOKEN_USER_B": "integration-test-token-user-b",
    "IT_TOKEN_SECOND_CLIENT": "integration-test-token-second-client",
    "IT_RESOURCE_TOKEN": "integration-test-token-resources",
}


def _free_ports(count: int) -> list[int]:
    socks = [socket.socket() for _ in range(count)]
    try:
        for sock in socks:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in socks]
    finally:
        for sock in socks:
            sock.close()


RECEIVER_TOML = """
public_origin = "https://127.0.0.1:{receiver}"
database = "beta.sqlite3"
deployment = "beta"
inspection_endpoint = true
fetch_ca_file = "kit-tls/ca.pem"
fetch_connect_timeout = 2.0
fetch_total_timeout = 2.0
max_decoded_bytes_per_resource = 1048576

[[credentials]]
id = "alpha-user-a"
token_env = "IT_TOKEN_USER_A"
user = "user-a"
tenant = "tenant-1"
client_id = "alpha-agent"
client_origin = "https://alpha.example"
resource_origins = ["https://127.0.0.1:{resource}", "https://localhost:{resource}"]

[[credentials]]
id = "alpha-user-b"
token_env = "IT_TOKEN_USER_B"
user = "user-b"
tenant = "tenant-1"
client_id = "alpha-agent"
client_origin = "https://alpha.example"

[[credentials]]
id = "xray-user-a"
token_env = "IT_TOKEN_SECOND_CLIENT"
user = "user-a"
tenant = "tenant-1"
client_id = "xray-agent"
client_origin = "https://xray.example"

[[resource_sources]]
origin = "https://127.0.0.1:{resource}"
token_env = "IT_RESOURCE_TOKEN"
allow_internal = true

[[resource_sources]]
origin = "https://localhost:{resource}"
token_env = "IT_RESOURCE_TOKEN"
allow_internal = false
"""

TARGET_TOML = """
[target]
name = "reference receiver in a separate process"
discovery_origin = "https://127.0.0.1:{receiver}"
ca_bundle = "receiver-tls/ca.pem"
inspection_url = "https://127.0.0.1:{receiver}/_ahp-test/state"

[client]
client_id = "alpha-agent"
client_origin = "https://alpha.example"
token_env = "IT_TOKEN_USER_A"

[user_b]
token_env = "IT_TOKEN_USER_B"

[second_client]
client_id = "xray-agent"
client_origin = "https://xray.example"
token_env = "IT_TOKEN_SECOND_CLIENT"

[capabilities]
remote_resources = true

[limits]
max_decoded_bytes_per_resource = 1048576
max_remote_bytes_per_resource = 1048576
remote_fetch_timeout_seconds = 2

[resources]
tls_dir = "kit-tls"
resource_port = {resource}
foreign_port = {foreign}
internal_port = {internal}
plain_port = {plain}
token_env = "IT_RESOURCE_TOKEN"
alias_host = "localhost"
large_mib = 16
"""

SENDER_TOML = """
client_id = "alpha-agent"
client_origin = "https://alpha.example"
database = "alpha.sqlite3"
ca_bundle = "receiver-tls/ca.pem"

[partners.beta]
discovery_origin = "https://127.0.0.1:{receiver}"
token_env = "IT_TOKEN_USER_A"
client_id = "beta-agent"
client_origin = "https://127.0.0.1:{receiver}"
"""


@pytest.fixture
def served(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Start ``ahp serve`` in its own process and yield the directory with all files."""
    for name, value in TOKENS.items():
        monkeypatch.setenv(name, value)
    ports = dict(zip(("receiver", "resource", "foreign", "internal", "plain"), _free_ports(5), strict=True))
    DevCA(tmp_path / "kit-tls", persistent=True)  # what `ahp dev-ca kit-tls` does
    (tmp_path / "receiver.toml").write_text(RECEIVER_TOML.format(**ports), encoding="utf-8")
    (tmp_path / "target.toml").write_text(TARGET_TOML.format(**ports), encoding="utf-8")
    (tmp_path / "sender.toml").write_text(SENDER_TOML.format(**ports), encoding="utf-8")
    log = open(tmp_path / "receiver.log", "wb")  # noqa: SIM115 (closed in the finally block)
    process = subprocess.Popen(
        [sys.executable, "-m", "ahp_kit.cli", "serve", "--config", str(tmp_path / "receiver.toml"),
         "--tls-dir", str(tmp_path / "receiver-tls")],
        stdout=log, stderr=log,
    )
    try:
        ca_file = tmp_path / "receiver-tls" / "ca.pem"
        url = f"https://127.0.0.1:{ports['receiver']}/.well-known/agent-handoff-spec.json"
        deadline = time.monotonic() + 60
        while True:
            if process.poll() is not None:
                log.flush()
                raise RuntimeError("ahp serve exited: " + (tmp_path / "receiver.log").read_text(errors="replace")[-2000:])
            try:
                context = ssl.create_default_context(cafile=str(ca_file))
                response = httpx.get(url, verify=context, timeout=2,
                                     headers={"Authorization": f"Bearer {TOKENS['IT_TOKEN_USER_A']}"})
                if response.status_code == 200:
                    break
            except (OSError, ssl.SSLError, httpx.HTTPError):
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("ahp serve did not become ready")
            time.sleep(0.2)
        yield tmp_path, ports
    finally:
        process.terminate()
        process.wait(timeout=20)
        log.close()


def test_suite_against_separate_process(served):
    directory, _ = served
    out = directory / "report"
    exit_code = conformance_main(["run", "--config", str(directory / "target.toml"), "--out", str(out)])
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    outcome = {r["id"]: r["outcome"] for r in report["results"]}
    problems = {test: result for test, result in outcome.items() if result in ("FAIL", "ERROR", "WARN")}
    assert problems == {}
    assert exit_code == 0
    # Everything that runs against the in-process reference also runs here, except the round trip,
    # which needs a way to make the target send a task back.
    skipped = sorted(test for test, result in outcome.items() if result == "SKIP")
    assert skipped == ["R-DISC-03", "R-MCP-03[audio]", "R-MCP-03[image]", "R-MCP-03[tool_result]",
                       "R-MCP-03[tool_use]", "R-RT-01"]
    for test in ("R-MIN-01", "R-IDEM-01", "R-IDEM-02", "R-ISO-02", "R-ID-06", "R-REM-01", "R-REM-05[allowed-origin]",
                 "R-REM-06", "R-REM-07", "R-REM-08", "R-REM-09", "R-BODY-07"):
        assert outcome[test] == "PASS", test
    text = (out / "report.json").read_text(encoding="utf-8") + (out / "report.md").read_text(encoding="utf-8")
    for token in TOKENS.values():
        assert token not in text


def test_ahp_send_and_resume(served, capsys):
    directory, ports = served
    (directory / "note.txt").write_text("Synthetic note for the CLI test.", encoding="utf-8")
    code = cli.main(["send", "--config", str(directory / "sender.toml"), "--to", "beta",
                     "--objective", "Synthetic transfer from the command line.",
                     "--text", f"note.txt={directory / 'note.txt'}"])
    output = capsys.readouterr().out
    assert code == 0, output
    assert f"continue at: https://127.0.0.1:{ports['receiver']}/continue/" in output
    assert cli.main(["resume", "--config", str(directory / "sender.toml")]) == 0
    assert capsys.readouterr().out == ""  # nothing was left unfinished
    assert cli.main(["send", "--config", str(directory / "sender.toml"), "--to", "nobody", "--objective", "x"]) == 2
