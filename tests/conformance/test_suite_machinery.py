"""The conformance suite itself: it runs green against the reference, reports stay free of tokens."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

import pytest

from ahp_kit import spec
from ahp_kit.conformance import load_target, run_suite
from ahp_kit.conformance.reference import ReferenceTarget
from ahp_kit.conformance.report import SecretInReport, write_reports

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def reference_report():
    reference = ReferenceTarget()
    with reference as target:
        yield run_suite(target, sender=reference.sender_context), target


def test_reference_receiver_passes(reference_report):
    report, _ = reference_report
    summary = report["summary"]
    failing = [(r["id"], r["message"]) for r in report["results"] if r["outcome"] in ("FAIL", "ERROR", "WARN")]
    assert failing == []
    assert summary["PASS"] > 50
    assert report["total"] == sum(summary.values())


def test_all_interop_tests_and_matrix_rows_are_covered(reference_report):
    report, _ = reference_report
    assert [k for k, v in report["interop_tests_16_3"].items() if not v["tests"]] == []
    assert [k for k, v in report["practical_matrix"].items() if not v["tests"]] == []


def test_every_result_has_metadata(reference_report):
    report, _ = reference_report
    ids = [r["id"] for r in report["results"]]
    assert len(ids) == len(set(ids)), "test IDs must be unique"
    for r in report["results"]:
        assert r["level"] in ("MUST", "SHOULD", "RECOMMENDED")
        assert r["section"] and r["title"]


def test_report_files_contain_no_tokens(reference_report, tmp_path):
    report, target = reference_report
    json_path, md_path = write_reports(report, target, tmp_path)
    text = json_path.read_text(encoding="utf-8") + md_path.read_text(encoding="utf-8")
    for secret in target.secrets():
        assert secret not in text
    leaky = dict(report, target={**report["target"], "name": target.user_a.token})
    with pytest.raises(SecretInReport):
        write_reports(leaky, target, tmp_path / "leaky")
    assert not (tmp_path / "leaky").exists()


def test_spec_version_file_matches_package():
    pinned = tomllib.loads((ROOT / "SPEC_VERSION").read_text(encoding="utf-8"))
    assert pinned["commit"] == spec.SPEC_COMMIT
    assert pinned["commit_date"] == spec.SPEC_COMMIT_DATE
    assert pinned["spec_status"] == spec.SPEC_STATUS


def test_example_target_loads(monkeypatch):
    monkeypatch.setenv("AHP_TOKEN_USER_A", "synthetic-example-token")
    target = load_target(ROOT / "examples" / "target.example.toml")
    assert target.discovery_origin == "https://receiver.example"
    assert target.user_a.client_id == "alpha-agent"
    assert target.user_b is None and target.second_client is None
    monkeypatch.delenv("AHP_TOKEN_USER_A")
    with pytest.raises(ValueError, match="AHP_TOKEN_USER_A"):
        load_target(ROOT / "examples" / "target.example.toml")


def test_coverage_map_uses_known_tests_and_statuses(reference_report):
    from ahp_kit.conformance.coverage import STATUS_TEXT, load_map

    report, _ = reference_report
    known = {r["id"].split("[", 1)[0] for r in report["results"]}
    for statement_id, entry in load_map().items():
        assert entry["status"] in STATUS_TEXT, statement_id
        assert set(entry.get("tests", [])) <= known, (statement_id, entry.get("tests"))


def test_coverage_map_matches_pinned_spec(reference_report):
    from ahp_kit.conformance.coverage import check_map, extract_statements, load_map, load_spec

    try:
        text = load_spec()
    except OSError:
        pytest.skip("the pinned specification could not be downloaded")
    report, _ = reference_report
    known = {r["id"].split("[", 1)[0] for r in report["results"]}
    assert check_map(extract_statements(text), load_map(), known) == []


@pytest.mark.slow
def test_meta_every_fault_caught_and_every_reading_passes():
    from ahp_kit.conformance.meta import run_meta

    result = run_meta()
    assert [f["fault"] for f in result["faults"] if not f["caught"]] == []
    assert [v["setting"] for v in result["variants"] if not v["passed"]] == []
