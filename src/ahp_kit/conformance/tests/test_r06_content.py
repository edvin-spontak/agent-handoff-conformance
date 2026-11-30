"""MCP content blocks (section 8.5, 16.3 no. 14)."""

from __future__ import annotations

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import require_exact, require_no_side_effects, require_success, totals


def _with_block(block):
    return p.package(conversation=[{"role": "assistant", "content": [{"type": "text", "text": "Synthetic text."}, block]}])


@pytest.mark.ahp(id="R-MCP-01", section="8.5", level="MUST", interop=(14,), matrix=("M13",),
                 title="An MCP block the target does not support gives 422 before any continuation exists")
@pytest.mark.parametrize("block_type", list(p.RICH_BLOCKS))
def test_unsupported_block(probe, verdict, target, block_type):
    if block_type in target.capabilities.rich_blocks:
        pytest.skip(f"the target declares support for {block_type} blocks")
    before = totals(probe)
    exchange = probe.handoff(_with_block(p.RICH_BLOCKS[block_type]))
    require_exact(exchange, 422, f"an unsupported {block_type} block", "8.5")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-MCP-02", section="5.2", level="MUST", interop=(14,), matrix=("M13",),
                 title="A content block with an unknown type gives 422 before any continuation exists")
def test_unknown_block_type(probe, verdict):
    before = totals(probe)
    exchange = probe.handoff(_with_block({"type": "synthetic_video", "url": "https://alpha.example/v"}))
    require_exact(exchange, 422, "an unknown content block type", "8.5")
    require_no_side_effects(probe, verdict, before, "the rejected transfer")


@pytest.mark.ahp(id="R-MCP-03", section="8.5", level="MAY", interop=(14,),
                 title="A richer MCP block the target declares as supported is accepted")
@pytest.mark.parametrize("block_type", list(p.RICH_BLOCKS))
def test_declared_block(probe, target, block_type):
    if block_type not in target.capabilities.rich_blocks:
        pytest.skip(f"the target does not declare support for {block_type} blocks")
    require_success(probe.handoff(_with_block(p.RICH_BLOCKS[block_type])), probe)
