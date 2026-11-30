"""Command line: ``ahp-conformance run --reference`` or ``ahp-conformance run --config target.toml``."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from .config import Target, load_target
from .plugin import AhpPlugin, SenderContext, TestResult
from .reference import ReferenceTarget
from .report import build_report, console_summary, write_reports

TESTS_DIR = Path(__file__).parent / "tests"
SENDER_TESTS_DIR = Path(__file__).parent / "sender_tests"


def _run_pytest(tests_dir: Path, plugin: AhpPlugin, select: str | None, verbose: bool) -> list[TestResult]:
    args = [
        str(tests_dir),
        "-c", str(tests_dir / "pytest.ini"),
        "--rootdir", str(tests_dir),
        "--import-mode=importlib",
        "-p", "no:cacheprovider",
        "-p", "no:anyio",
        "-W", "ignore::pytest.PytestAssertRewriteWarning",
        "--strict-markers",
    ]
    if verbose:
        args += ["-q", "--no-header", "-o", "console_output_style=classic"]
    else:
        args += ["-p", "no:terminal"]  # the console summary replaces pytest's own output
    if select:
        args += ["-k", select]
    code = pytest.main(args, plugins=[plugin])
    if code in (pytest.ExitCode.INTERNAL_ERROR, pytest.ExitCode.USAGE_ERROR, pytest.ExitCode.INTERRUPTED):
        raise RuntimeError(f"pytest could not run the suite in {tests_dir.name} (exit code {int(code)})")
    return plugin.results


def run_suite(
    target: Target | None,
    *,
    sender: SenderContext | None = None,
    select: str | None = None,
    verbose: bool = False,
) -> dict[str, Any]:
    """Run the receiver suite against ``target`` and, with ``sender``, the sender suite. Returns the report."""
    started = time.time()
    clock = time.monotonic()
    results: list[TestResult] = []
    if target is not None:
        results += _run_pytest(TESTS_DIR, AhpPlugin(target=target), select, verbose)
    if sender is not None:
        results += _run_pytest(SENDER_TESTS_DIR, AhpPlugin(sender=sender), select, verbose)
    if not results:
        raise RuntimeError("no tests ran")
    return build_report(results, target, started, time.monotonic() - clock,
                        sender_name=sender.adapter.name if sender else None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ahp-conformance", description="Unofficial AHP v1 conformance suite")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run the receiver suite")
    source = run.add_mutually_exclusive_group(required=True)
    source.add_argument("--config", type=Path, help="TOML file describing the target receiver")
    source.add_argument("--reference", action="store_true", help="start the reference receiver locally and test it")
    run.add_argument("--out", type=Path, default=Path("ahp-report"), help="directory for report.json and report.md")
    run.add_argument("-k", dest="select", help="only run tests matching this pytest -k expression")
    run.add_argument("-v", "--verbose", action="store_true", help="show pytest progress")
    args = parser.parse_args(argv)

    if args.reference:
        reference = ReferenceTarget()
        with reference as target:
            report = run_suite(target, sender=reference.sender_context, select=args.select, verbose=args.verbose)
            json_path, md_path = write_reports(report, target, args.out)
    else:
        target = load_target(args.config)
        report = run_suite(target, select=args.select, verbose=args.verbose)
        json_path, md_path = write_reports(report, target, args.out)

    print(console_summary(report))
    print(f"Reports: {json_path} and {md_path}")
    failed = report["summary"]["FAIL"] + report["summary"]["ERROR"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
