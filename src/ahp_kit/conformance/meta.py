"""Meta-test: does the suite catch real violations, and do both readings of an open rule pass?

Part 1, faults: for every deliberate defect in receiver/faults.py the suite runs
against a reference with exactly that defect switched on. The defect counts as
caught when every expected test reports FAIL.

Part 2, variants: where the specification allows two behaviours, the receiver
suite runs against the reference with the alternative reading. A variant passes
when no test reports FAIL or ERROR; the related AMBIGUOUS tests then show the
other behaviour. This is the evidence behind docs/FINDINGS.md.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..receiver.faults import RECEIVER_FAULTS, SENDER_FAULTS, VARIANTS
from .reference import ReferenceTarget
from .runner import run_suite

FAULT_EXPECTATIONS: dict[str, tuple[str, ...]] = {
    "ignore-idempotency": ("R-IDEM-01", "R-IDEM-02", "R-IDEM-03"),
    "no-conflict-check": ("R-IDEM-04", "R-IDEM-05", "R-IDEM-06"),
    "unscoped-keys": ("R-ISO-02", "R-ISO-03"),
    "shared-threads": ("R-ISO-01",),
    "client-id-only-binding": ("R-ID-04", "R-ID-07"),
    "http-redirect-url": ("R-MIN-01",),
    "partial-resources": ("R-REM-10",),
    "unchecked-redirects": ("R-REM-04", "R-REM-05"),
    "lenient-base64": ("R-RES-03",),
    "accept-unsupported-blocks": ("R-MCP-01",),
    "forward-sender-token": ("R-REM-01",),
    "no-size-limit": ("R-REM-08",),
    "leaky-errors": ("R-ERR-01",),
    "sender-new-key-on-retry": ("S-RETRY-01",),
    "sender-trusts-any-redirect": ("S-RED-01",),
    "sender-accepts-foreign-endpoint": ("S-DISC-01",),
}

VARIANT_TESTS: dict[str, tuple[str, ...]] = {
    "fingerprint_mode": ("R-IDEM-07",),
    "key_case": ("R-IDEM-08",),
    "origin_spelling": ("R-ID-10",),
    "representation_failure": ("R-REM-12",),
    "whitespace_names": ("R-RES-09",),
    "foreign_thread": ("R-ISO-04",),
}


def _base(test_id: str) -> str:
    return test_id.split("[", 1)[0]


@dataclass
class FaultResult:
    fault: str
    description: str
    expected: list[str]
    caught: bool
    failing_tests: list[str] = field(default_factory=list)


@dataclass
class VariantResult:
    setting: str
    default: str
    alternative: str
    passed: bool
    failing_tests: list[str]
    default_behaviour: list[str]
    alternative_behaviour: list[str]


def _outcomes(report: dict[str, Any], bases: tuple[str, ...]) -> list[str]:
    return [f"{r['id']}: {r['message']}" for r in report["results"] if _base(r["id"]) in bases]


def run_faults() -> list[FaultResult]:
    assert set(FAULT_EXPECTATIONS) == set(RECEIVER_FAULTS) | set(SENDER_FAULTS), "every fault needs an expectation"
    results = []
    for fault, expected in FAULT_EXPECTATIONS.items():
        is_sender = fault in SENDER_FAULTS
        reference = ReferenceTarget(
            faults=frozenset() if is_sender else frozenset({fault}),
            sender_faults=frozenset({fault}) if is_sender else frozenset(),
        )
        with reference as target:
            report = run_suite(None if is_sender else target, sender=reference.sender_context if is_sender else None)
        failing = [r["id"] for r in report["results"] if r["outcome"] in ("FAIL", "ERROR")]
        caught = all(any(_base(f) == e for f in failing) for e in expected)
        description = SENDER_FAULTS.get(fault) or RECEIVER_FAULTS[fault]
        results.append(FaultResult(fault, description, list(expected), caught, failing))
    return results


def run_variants() -> list[VariantResult]:
    with ReferenceTarget() as target:
        default_report = run_suite(target)
    results = []
    for setting, (default, alternative) in VARIANTS.items():
        with ReferenceTarget(variants={setting: alternative}) as target:
            report = run_suite(target)
        failing = [r["id"] for r in report["results"] if r["outcome"] in ("FAIL", "ERROR")]
        bases = VARIANT_TESTS[setting]
        results.append(VariantResult(
            setting, default, alternative, not failing, failing,
            _outcomes(default_report, bases), _outcomes(report, bases),
        ))
    return results


def render_markdown(faults: list[FaultResult], variants: list[VariantResult]) -> str:
    caught = sum(f.caught for f in faults)
    lines = ["# Meta-test", "",
             f"Deliberate defects caught by the suite: **{caught} of {len(faults)}**.",
             f"Alternative readings that pass every MUST test: **{sum(v.passed for v in variants)} of {len(variants)}**.",
             "", "## Deliberate defects", "",
             "| Defect | What it breaks | Expected FAIL | Caught | Tests that failed |",
             "| --- | --- | --- | --- | --- |"]
    for f in faults:
        lines.append(f"| `{f.fault}` | {f.description} | {', '.join(f.expected)} | {'yes' if f.caught else '**no**'} | "
                     f"{len(f.failing_tests)} |")
    lines += ["", "## Alternative readings", "",
              "| Setting | Default | Alternative | Every MUST test passes | Behaviour (default, then alternative) |",
              "| --- | --- | --- | --- | --- |"]
    for v in variants:
        behaviour = "<br>".join(v.default_behaviour + ["**alternative:**"] + v.alternative_behaviour)
        lines.append(f"| `{v.setting}` | {v.default} | {v.alternative} | {'yes' if v.passed else '**no**'} | {behaviour} |")
    lines.append("")
    return "\n".join(lines)


def run_meta(out_dir: Path | None = None) -> dict[str, Any]:
    started = time.monotonic()
    faults = run_faults()
    variants = run_variants()
    result = {
        "faults": [asdict(f) for f in faults],
        "variants": [asdict(v) for v in variants],
        "faults_caught": sum(f.caught for f in faults),
        "faults_total": len(faults),
        "variants_passed": sum(v.passed for v in variants),
        "variants_total": len(variants),
        "duration_seconds": round(time.monotonic() - started, 1),
    }
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "meta.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
        (out_dir / "meta.md").write_text(render_markdown(faults, variants), encoding="utf-8", newline="\n")
    return result
