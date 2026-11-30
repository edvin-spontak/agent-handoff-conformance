"""Meta-test: does the suite catch real violations, and do both readings of an open rule pass?

Part 1, defects: for every deliberate defect in receiver/faults.py the suite runs
against a reference with exactly that defect switched on. The defect counts as
caught when every expected test reports FAIL. A test that only errors does not
count.

Part 2, readings: where the specification allows two behaviours, the receiver
suite runs against the reference with the alternative reading. A reading passes
when no test reports FAIL or ERROR. The linked tests must also show a different
result than with the default reading; otherwise the setting changed nothing and
proves nothing. This is the evidence behind docs/FINDINGS.md.

The report also states the reach of part 1: how many tests at MUST level are
the target of a defect and fail in that run, how many only fail as a side
effect of a defect aimed elsewhere, and which have never been seen failing.
About the last group the meta-test says nothing.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..receiver.faults import RECEIVER_FAULTS, SENDER_FAULTS, VARIANTS
from .reference import ReferenceTarget
from .runner import run_suite

# defect -> tests that must FAIL when it is switched on
FAULT_EXPECTATIONS: dict[str, tuple[str, ...]] = {
    "accept-any-token": ("R-ID-01", "R-ID-02"),
    "no-client-binding": ("R-ID-04", "R-ID-05", "R-ID-06", "R-ID-07"),
    "client-id-only-binding": ("R-ID-04", "R-ID-07"),
    "prefix-origin-match": ("R-ID-11",),
    "optional-idempotency-key": ("R-HDR-04",),
    "ignore-idempotency": ("R-IDEM-01", "R-IDEM-02", "R-IDEM-03"),
    "no-conflict-check": ("R-IDEM-04", "R-IDEM-05", "R-IDEM-06"),
    "unscoped-keys": ("R-ISO-02", "R-ISO-03"),
    "shared-threads": ("R-ISO-01",),
    "http-redirect-url": ("R-MIN-01",),
    "lenient-base64": ("R-RES-03", "R-RES-04"),
    "accept-unsupported-blocks": ("R-MCP-01",),
    "leaky-errors": ("R-ERR-01",),
    "partial-resources": ("R-REM-10",),
    "no-origin-allowlist": ("R-REM-02",),
    "no-internal-address-check": ("R-REM-05", "R-REM-06"),
    "unchecked-redirects": ("R-REM-04", "R-REM-05"),
    "forward-sender-token": ("R-REM-01",),
    "no-size-limit": ("R-REM-08", "R-BODY-07"),
    "no-total-timeout": ("R-REM-07",),
    "trust-asserted-media-type": ("R-REM-09",),
    "sender-new-key-on-retry": ("S-RETRY-01", "S-RETRY-02"),
    "sender-reuses-key": ("S-KEY-01",),
    "sender-omits-client-origin": ("S-POST-01",),
    "sender-skips-url-check": ("S-RED-01",),
    "sender-trusts-any-redirect": ("S-RED-01",),
    "sender-accepts-foreign-endpoint": ("S-DISC-01",),
}

# setting -> (finding in docs/FINDINGS.md, tests that show the two behaviours)
VARIANT_TESTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "fingerprint_mode": ("F1", ("R-IDEM-07",)),
    "key_case": ("F2", ("R-IDEM-08",)),
    "origin_spelling": ("F3", ("R-ID-10",)),
    "representation_failure": ("F4", ("R-REM-12",)),
    "foreign_thread": ("F5", ("R-ISO-04",)),
    "whitespace_names": ("F6", ("R-RES-09",)),
    "input_leniency": ("F7", ("R-HDR-01", "R-RES-10")),
}


def _base(test_id: str) -> str:
    return test_id.split("[", 1)[0]


@dataclass
class FaultResult:
    fault: str
    side: str  # "receiver" or "sender"
    description: str
    expected: list[str]
    caught: bool
    failed_tests: list[str]
    errored_tests: list[str]


@dataclass
class Reach:
    """Which tests at MUST level the defects exercise. Records of unobservable duties (N-...) are left out."""

    must_tests: list[str]
    targeted: list[str]  # a defect is aimed at this test, and the test reported FAIL in that run
    side_effect_only: list[str]  # reported FAIL only in runs of defects aimed at other tests
    never_failed: list[str]


@dataclass
class VariantResult:
    setting: str
    finding: str
    default: str
    alternative: str
    passed: bool  # no FAIL and no ERROR with the alternative reading
    differs: bool  # the linked tests show another result than with the default reading
    failing_tests: list[str]
    default_behaviour: list[str]
    alternative_behaviour: list[str]


def _behaviour(report: dict[str, Any], bases: tuple[str, ...]) -> list[str]:
    return [f"{r['id']}: {r['outcome']}{' - ' + r['message'] if r['message'] else ''}"
            for r in report["results"] if _base(r["id"]) in bases]


def _ids(report: dict[str, Any], outcome: str) -> list[str]:
    return [r["id"] for r in report["results"] if r["outcome"] == outcome]


def run_faults() -> tuple[list[FaultResult], Reach]:
    if set(FAULT_EXPECTATIONS) != set(RECEIVER_FAULTS) | set(SENDER_FAULTS):
        raise RuntimeError("every defect in faults.py needs exactly one entry in FAULT_EXPECTATIONS")
    results = []
    levels: dict[str, str] = {}
    seen_failing: set[str] = set()
    for fault, expected in FAULT_EXPECTATIONS.items():
        is_sender = fault in SENDER_FAULTS
        reference = ReferenceTarget(
            faults=frozenset() if is_sender else frozenset({fault}),
            sender_faults=frozenset({fault}) if is_sender else frozenset(),
        )
        with reference as target:
            report = run_suite(None if is_sender else target, sender=reference.sender_context if is_sender else None)
        failed = _ids(report, "FAIL")
        levels.update({_base(r["id"]): r["level"] for r in report["results"]})
        seen_failing.update(_base(test) for test in failed)
        caught = all(any(_base(test) == wanted for test in failed) for wanted in expected)
        description = SENDER_FAULTS[fault] if is_sender else RECEIVER_FAULTS[fault]
        results.append(FaultResult(fault, "sender" if is_sender else "receiver", description, list(expected),
                                   caught, failed, _ids(report, "ERROR")))
    must_tests = sorted(test for test, level in levels.items() if level == "MUST" and not test.startswith("N-"))
    hit = {wanted for result in results for wanted in result.expected
           if any(_base(test) == wanted for test in result.failed_tests)}
    reach = Reach(
        must_tests,
        targeted=[t for t in must_tests if t in hit],
        side_effect_only=[t for t in must_tests if t in seen_failing and t not in hit],
        never_failed=[t for t in must_tests if t not in seen_failing],
    )
    return results, reach


def run_variants() -> list[VariantResult]:
    if set(VARIANT_TESTS) != set(VARIANTS):
        raise RuntimeError("every setting in faults.VARIANTS needs an entry in VARIANT_TESTS")
    with ReferenceTarget() as target:
        default_report = run_suite(target)
    baseline_problems = _ids(default_report, "FAIL") + _ids(default_report, "ERROR")
    if baseline_problems:
        raise RuntimeError(f"the reference with default settings does not pass: {baseline_problems}")
    results = []
    for setting, (default, alternative) in VARIANTS.items():
        with ReferenceTarget(variants={setting: alternative}) as target:
            report = run_suite(target)
        failing = _ids(report, "FAIL") + _ids(report, "ERROR")
        finding, bases = VARIANT_TESTS[setting]
        before, after = _behaviour(default_report, bases), _behaviour(report, bases)
        results.append(VariantResult(setting, finding, default, alternative, not failing, before != after,
                                     failing, before, after))
    return results


def render_markdown(faults: list[FaultResult], variants: list[VariantResult], reach: Reach) -> str:
    caught = sum(f.caught for f in faults)
    good = sum(v.passed and v.differs for v in variants)
    lines = [
        "# Meta-test",
        "",
        "Generated by `ahp-conformance meta`.",
        "",
        f"Deliberate defects caught by the suite: **{caught} of {len(faults)}**.",
        f"Alternative readings that pass every MUST test and change the observed result: **{good} of {len(variants)}**.",
        "",
        "## Deliberate defects",
        "",
        "Each row is one run of the suite against the reference with exactly this defect switched on.",
        "",
        "| Defect | In | What it breaks | Tests that must fail | Caught | Tests that failed |",
        "| --- | --- | --- | --- | --- | ---: |",
    ]
    for f in faults:
        lines.append(f"| `{f.fault}` | {f.side} | {f.description} | {', '.join(f.expected)} | "
                     f"{'yes' if f.caught else '**no**'} | {len(f.failed_tests)} |")
    lines += [
        "",
        "## Reach of the defects",
        "",
        f"The suites have {len(reach.must_tests)} tests at MUST level. (Records of duties that cannot be observed "
        "from outside, N-01 and following, are not counted.)",
        "",
        f"* **{len(reach.targeted)}** are the target of at least one defect and reported FAIL in that run. "
        "For these the meta-test shows that the test's own check works.",
        f"* **{len(reach.side_effect_only)}** reported FAIL only as a side effect of a defect aimed at another test, "
        "for example because every success response had an unsafe redirect URL. That shows less: "
        + (", ".join(reach.side_effect_only) or "none") + ".",
        f"* **{len(reach.never_failed)}** have never been seen failing. The meta-test says nothing about them, and a "
        "mistake in one of them would not show up here: " + (", ".join(reach.never_failed) or "none") + ".",
        "",
        "## Alternative readings",
        "",
        "Each row is one run of the receiver suite against the reference with the alternative reading.",
        "",
        "| Setting | Finding | Default | Alternative | No FAIL or ERROR | Observed result changes |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for v in variants:
        lines.append(f"| `{v.setting}` | {v.finding} | {v.default} | {v.alternative} | "
                     f"{'yes' if v.passed else '**no**'} | {'yes' if v.differs else '**no**'} |")
    for v in variants:
        lines += ["", f"### {v.finding}: `{v.setting}`", "", f"With `{v.default}` (default):", ""]
        lines += [f"- {line}" for line in v.default_behaviour]
        lines += ["", f"With `{v.alternative}`:", ""]
        lines += [f"- {line}" for line in v.alternative_behaviour]
    lines.append("")
    return "\n".join(lines)


def run_meta(out_dir: Path | None = None) -> dict[str, Any]:
    started = time.monotonic()
    faults, reach = run_faults()
    variants = run_variants()
    result = {
        "faults": [asdict(f) for f in faults],
        "variants": [asdict(v) for v in variants],
        "faults_caught": sum(f.caught for f in faults),
        "faults_total": len(faults),
        "variants_passed": sum(v.passed and v.differs for v in variants),
        "variants_total": len(variants),
        "must_tests": len(reach.must_tests),
        "must_tests_targeted": len(reach.targeted),
        "must_tests_side_effect_only": reach.side_effect_only,
        "must_tests_never_failed": reach.never_failed,
        "duration_seconds": round(time.monotonic() - started, 1),
    }
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "meta.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
        (out_dir / "meta.md").write_text(render_markdown(faults, variants, reach), encoding="utf-8", newline="\n")
    return result
