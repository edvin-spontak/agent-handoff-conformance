"""pytest plugin that turns test runs into AHP verdicts.

Outcomes:

* PASS: every checked requirement held.
* FAIL: a MUST requirement was violated. Only MUST tests can fail.
* WARN: a SHOULD or RECOMMENDED expectation was not met (for example a
  different 4xx code than the RECOMMENDED one in section 12).
* SKIP: the target did not declare the capability or identity the test needs.
* NOT-OBSERVABLE: the requirement cannot be checked from outside; the reason is recorded.
* AMBIGUOUS: the specification allows more than one result; the target's behaviour is recorded.
* ERROR: the test could not run (for example discovery failed). Not a verdict on the spec.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import pytest

from .catalog import LEVELS, MATRIX
from .config import Target
from .probe_receiver import DiscoveryFailed, Probe, Recorder

if TYPE_CHECKING:
    from .fault_receiver import FaultReceiver
    from .sender_adapter import SenderAdapter

NOT_OBSERVABLE = "NOT-OBSERVABLE: "
MAX_EVIDENCE = 12


class MustViolation(AssertionError):
    """A MUST requirement was violated."""


def must(condition: bool, message: str) -> None:
    if not condition:
        raise MustViolation(message)


@dataclass(frozen=True)
class TestMeta:
    id: str
    title: str
    section: str
    level: str
    interop: tuple[int, ...] = ()
    matrix: tuple[str, ...] = ()


def meta_of(item: pytest.Item) -> TestMeta:
    marker = item.get_closest_marker("ahp")
    if marker is None:
        raise pytest.UsageError(f"{item.nodeid} has no @pytest.mark.ahp metadata")
    kwargs = dict(marker.kwargs)
    level = kwargs["level"]
    if level not in LEVELS:
        raise pytest.UsageError(f"{item.nodeid}: unknown level {level}")
    matrix = tuple(kwargs.get("matrix", ()))
    for key in matrix:
        if key not in MATRIX:
            raise pytest.UsageError(f"{item.nodeid}: unknown matrix row {key}")
    test_id = kwargs["id"]
    if hasattr(item, "callspec") and item.callspec.id != test_id:
        test_id = f"{test_id}[{item.callspec.id}]"
    return TestMeta(
        id=test_id,
        title=kwargs["title"],
        section=kwargs["section"],
        level=level,
        interop=tuple(kwargs.get("interop", ())),
        matrix=matrix,
    )


class Verdict:
    """Collects what a test observed besides plain pass/fail."""

    def __init__(self, level: str) -> None:
        self.level = level
        self.warnings: list[str] = []
        self.ambiguities: list[str] = []
        self.notes: list[str] = []

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def ambiguous(self, observed: str) -> None:
        self.ambiguities.append(observed)

    def note(self, message: str) -> None:
        self.notes.append(message)

    def not_observable(self, reason: str) -> None:
        pytest.skip(NOT_OBSERVABLE + reason)


@dataclass
class TestResult:
    meta: TestMeta
    outcome: str
    message: str
    notes: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    duration: float = 0.0


def _skip_reason(report: pytest.TestReport) -> str:
    longrepr = report.longrepr
    reason = longrepr[2] if isinstance(longrepr, tuple) else str(longrepr)
    return str(reason).removeprefix("Skipped: ")


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip() or type(exc).__name__
    return text.splitlines()[0]


@dataclass
class SenderContext:
    """What the sender suite needs: the sender under test and the misbehaving receiver."""

    adapter: SenderAdapter
    fault: FaultReceiver
    token: str = field(repr=False)


class AhpPlugin:
    def __init__(self, target: Target | None = None, sender: SenderContext | None = None) -> None:
        self._target = target
        self._sender = sender
        self.results: list[TestResult] = []
        self._endpoint_cache: dict[str, str] = {}

    # --- configuration and fixtures ------------------------------------------------------

    def pytest_configure(self, config: pytest.Config) -> None:
        config.addinivalue_line(
            "markers", "ahp(id, title, section, level, interop=(), matrix=()): AHP conformance metadata"
        )

    @pytest.fixture
    def target(self) -> Target:
        if self._target is None:
            pytest.skip("no receiver target in this run")
        return self._target

    @pytest.fixture
    def sender_ctx(self) -> SenderContext:
        if self._sender is None:
            pytest.skip("no sender adapter in this run")
        return self._sender

    @pytest.fixture
    def verdict(self, request: pytest.FixtureRequest) -> Verdict:
        found = Verdict(meta_of(request.node).level)
        request.node._ahp_verdict = found
        return found

    @pytest.fixture
    def probe(self, request: pytest.FixtureRequest, verdict: Verdict, target: Target):
        recorder = Recorder()
        request.node._ahp_recorder = recorder
        found = Probe(target, recorder, self._endpoint_cache)
        yield found
        found.close()

    # --- result collection ------------------------------------------------------------------

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo):
        outcome = yield
        report = outcome.get_result()
        item.__dict__.setdefault("_ahp_reports", {})[report.when] = (report, call.excinfo)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_protocol(self, item: pytest.Item, nextitem: pytest.Item | None):
        started = time.monotonic()
        yield
        result = self._result(item)
        result.duration = time.monotonic() - started
        self.results.append(result)

    def _result(self, item: pytest.Item) -> TestResult:
        meta = meta_of(item)
        reports: dict[str, Any] = item.__dict__.get("_ahp_reports", {})
        verdict: Verdict | None = item.__dict__.get("_ahp_verdict")
        recorder: Recorder | None = item.__dict__.get("_ahp_recorder")
        notes = list(verdict.notes) if verdict else []
        evidence = [e.evidence() for e in recorder.exchanges] if recorder else []
        if len(evidence) > MAX_EVIDENCE:
            notes.append(f"{len(evidence)} requests sent; the first {MAX_EVIDENCE} are shown")
            evidence = evidence[:MAX_EVIDENCE]

        def done(outcome: str, message: str) -> TestResult:
            return TestResult(meta, outcome, message, notes, evidence)

        for phase in ("setup", "call", "teardown"):
            report, excinfo = reports.get(phase, (None, None))
            if report is None:
                continue
            if report.skipped:
                reason = _skip_reason(report)
                if reason.startswith(NOT_OBSERVABLE):
                    return done("NOT-OBSERVABLE", reason[len(NOT_OBSERVABLE) :])
                return done("SKIP", reason)
            if report.failed:
                exc = excinfo.value if excinfo is not None else None
                if isinstance(exc, DiscoveryFailed):
                    return done("ERROR", f"discovery failed: {exc}")
                if phase == "call" and isinstance(exc, AssertionError):
                    message = _first_line(exc)
                    if meta.level == "MUST":
                        return done("FAIL", message)
                    return done("WARN", message)
                text = _first_line(exc) if exc is not None else "unknown error"
                return done("ERROR", f"{type(exc).__name__ if exc else 'error'} in {phase}: {text}")
        if verdict and verdict.ambiguities:
            return done("AMBIGUOUS", "; ".join(verdict.ambiguities))
        if verdict and verdict.warnings:
            return done("WARN", "; ".join(verdict.warnings))
        return done("PASS", "")
