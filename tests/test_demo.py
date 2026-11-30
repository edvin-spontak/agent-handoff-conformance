"""The demo: the offline run end to end, and the live code path against a mocked API."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _demo_module():
    spec = importlib.util.spec_from_file_location("handoff_demo", ROOT / "demo" / "handoff_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_offline_demo(tmp_path, capsys):
    module = _demo_module()
    assert module.main(["--out", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "one thread ID across both products: True" in output
    assert "two transfers, two keys: True" in output
    assert "transferred: 3 (user, assistant, user)" in output
    beta_page = (tmp_path / "continuation-beta.html").read_text(encoding="utf-8")
    assert "untrusted" in beta_page and "synthetic-decision.txt" in beta_page
    alpha_page = (tmp_path / "continuation-alpha.html").read_text(encoding="utf-8")
    assert "Transfer 1: sent to the other application" in alpha_page
    assert "Transfer 2: received" in alpha_page and "client-note-draft.txt" in alpha_page


def _mock_client(handler):
    anthropic = pytest.importorskip("anthropic", reason="the optional [demo] extra is not installed")
    httpx2 = pytest.importorskip("httpx2")
    return anthropic.Anthropic(
        api_key="not-a-real-key",
        max_retries=0,
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler)),
    ), httpx2


def _message(stop_reason: str, text: str) -> dict:
    return {
        "id": "msg_synthetic", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "content": [{"type": "thinking", "thinking": "", "signature": "synthetic"}, {"type": "text", "text": text}],
        "stop_reason": stop_reason, "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }


def test_live_agent_builds_a_valid_request_and_reads_the_answer():
    """No network and no key: the SDK talks to a mock transport that records the request."""
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["beta"] = request.headers.get("anthropic-beta", "")
        seen["body"] = json.loads(request.content)
        return httpx2.Response(200, json=_message("end_turn", "  Synthetic draft.  "))

    client, httpx2 = _mock_client(handler)
    module = _demo_module()
    answer = module.Agent(True, client=client).reply("beta", module.BETA_SYSTEM, "Please work on the objective.")
    assert answer == "Synthetic draft."
    assert seen["path"] == "/v1/messages"
    assert "server-side-fallback-2026-07-01" in seen["beta"]
    body = seen["body"]
    assert body["model"] == "claude-opus-5-5"
    assert body["fallbacks"] == "default"
    assert body["output_config"] == {"effort": "medium"}
    assert body["system"] == module.BETA_SYSTEM
    assert body["messages"] == [{"role": "user", "content": "Please work on the objective."}]
    assert "thinking" not in body  # thinking is always on for this model; nothing to configure


def test_live_agent_stops_on_a_refusal():
    def handler(_request):
        return httpx2.Response(200, json=_message("refusal", ""))

    client, httpx2 = _mock_client(handler)
    module = _demo_module()
    with pytest.raises(SystemExit):
        module.Agent(True, client=client).reply("alpha", module.ALPHA_SYSTEM, "Summarize.")
