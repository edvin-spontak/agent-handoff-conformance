"""The conformance suite itself: verdict rules, reports, configuration files and the pinned specification."""

from __future__ import annotations

import socket
import tomllib
from pathlib import Path

import pytest

from ahp_kit import spec
from ahp_kit.conformance import catalog, load_target, run_suite
from ahp_kit.conformance.checks import recommend_rejected, require_rejected
from ahp_kit.conformance.config import Identity, Target
from ahp_kit.conformance.coverage import STATUS_TEXT, check_map, extract_statements, load_extra_tests, load_map
from ahp_kit.conformance.meta import FAULT_EXPECTATIONS, VARIANT_TESTS
from ahp_kit.conformance.plugin import MustViolation, Verdict
from ahp_kit.conformance.probe_receiver import Exchange
from ahp_kit.conformance.reference import ReferenceTarget
from ahp_kit.conformance.report import SecretInReport, write_reports
from ahp_kit.devtls import DevCA
from ahp_kit.receiver import ReceiverConfig
from ahp_kit.receiver.faults import RECEIVER_FAULTS, SENDER_FAULTS, VARIANTS
from ahp_kit.receiver.resources import Fetcher
from ahp_kit.sender.cli import load_sender

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def reference_report():
    reference = ReferenceTarget()
    with reference as target:
        yield run_suite(target, sender=reference.sender_context), target


def _base_ids(report) -> set[str]:
    return {r["id"].split("[", 1)[0] for r in report["results"]}


# --- the reference run -----------------------------------------------------------------------


def test_reference_passes_both_suites(reference_report):
    report, _ = reference_report
    summary = report["summary"]
    problems = [(r["id"], r["outcome"], r["message"]) for r in report["results"] if r["outcome"] in ("FAIL", "ERROR", "WARN")]
    assert problems == []
    assert summary["PASS"] > 100
    assert report["total"] == sum(summary.values())


def test_all_interop_tests_and_matrix_rows_are_covered(reference_report):
    report, _ = reference_report
    assert [k for k, v in report["interop_tests_16_3"].items() if not v["tests"]] == []
    assert [k for k, v in report["practical_matrix"].items() if not v["tests"]] == []


def test_every_result_has_metadata_and_evidence(reference_report):
    report, _ = reference_report
    ids = [r["id"] for r in report["results"]]
    assert len(ids) == len(set(ids)), "test IDs must be unique"
    for r in report["results"]:
        assert r["level"] in catalog.LEVELS
        assert r["section"] and r["title"]
        if r["outcome"] in ("SKIP", "NOT-OBSERVABLE") or r["id"] == "R-RT-01":
            continue
        assert r["evidence"], f"{r['id']} has no evidence"
    sender = next(r for r in report["results"] if r["id"] == "S-RETRY-01")
    posts = [e for e in sender["evidence"] if e["request"].startswith("POST")]
    assert len(posts) >= 2 and posts[0]["headers"]["authorization"] == "<redacted>"


def test_report_files_contain_no_tokens(reference_report, tmp_path):
    report, target = reference_report
    json_path, md_path = write_reports(report, target, tmp_path)
    text = json_path.read_text(encoding="utf-8") + md_path.read_text(encoding="utf-8")
    for secret in target.secrets():
        assert secret not in text
    assert b"\r\n" not in json_path.read_bytes() + md_path.read_bytes()
    leaky = dict(report, target={**report["target"], "name": target.user_a.token})
    with pytest.raises(SecretInReport):
        write_reports(leaky, target, tmp_path / "leaky")
    assert not (tmp_path / "leaky").exists()


def test_unreachable_target_gives_errors_not_failures():
    with socket.socket() as sock:  # a port where nothing listens
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    target = Target(
        name="nothing listens here",
        discovery_origin=f"https://127.0.0.1:{port}",
        user_a=Identity("user_a", "alpha-agent", "https://alpha.example", "synthetic-token"),
        timeout=5.0,
    )
    report = run_suite(target)
    outcomes = {r["outcome"] for r in report["results"]}
    assert outcomes <= {"ERROR", "SKIP", "NOT-OBSERVABLE"}
    assert report["summary"]["ERROR"] > 50
    assert all("unreachable" in r["message"] for r in report["results"] if r["outcome"] == "ERROR")


# --- the rule for FAIL and WARN ----------------------------------------------------------------


def _exchange(status):
    return Exchange("POST", "https://beta.example/handoffs", {}, status, error=None if status else "ReadTimeout")


def test_explicit_must_accepting_is_a_violation():
    verdict = Verdict("MUST")
    with pytest.raises(MustViolation, match="accepted with 200"):
        require_rejected(_exchange(200), verdict, 401, "a handoff without credentials")
    with pytest.raises(MustViolation, match="no response"):
        require_rejected(_exchange(None), verdict, 401, "a handoff without credentials")
    require_rejected(_exchange(401), verdict, 401, "x")
    assert verdict.warnings == []
    require_rejected(_exchange(403), verdict, (400, 422), "x")
    assert verdict.warnings == ["x was rejected with 403; section 12 recommends 400 or 422"]


def test_value_rule_accepting_is_only_a_warning():
    verdict = Verdict("RECOMMENDED")
    assert recommend_rejected(_exchange(400), verdict, 400, "a thread ID with a space") is True
    assert verdict.warnings == []
    assert recommend_rejected(_exchange(200), verdict, 400, "a thread ID with a space") is False
    assert "was accepted with 200" in verdict.warnings[0] and "section 2" in verdict.warnings[0]
    assert recommend_rejected(_exchange(500), verdict, 400, "y") is True
    assert verdict.warnings[1] == "y was rejected with 500; section 12 recommends 400"
    assert recommend_rejected(_exchange(None), verdict, 400, "z") is False


def test_levels_of_the_tests(reference_report):
    """Tests whose only basis is a value rule plus the RECOMMENDED table in 12 must not be able to FAIL."""
    report, _ = reference_report
    level = {r["id"].split("[", 1)[0]: r["level"] for r in report["results"]}
    for test in ("R-HDR-01", "R-HDR-03", "R-HDR-05", "R-BODY-01", "R-BODY-05", "R-BODY-06", "R-RES-06", "R-RES-10",
                 "R-ID-08", "R-REM-14"):
        assert level[test] == "RECOMMENDED", test
    for test in ("R-HDR-04", "R-RES-03", "R-ID-11", "R-ID-09", "R-BODY-07", "R-REM-13", "R-MCP-01", "R-IDEM-04"):
        assert level[test] == "MUST", test
    assert level["R-DISC-03"] == level["R-MCP-03"] == "MAY"


def test_receiver_that_keeps_references_gets_no_failures(monkeypatch):
    """8.6 lets a receiver "create a durable, authorized reference" instead of downloading before it answers.

    Such a receiver cannot show by a rejection that it refuses a bad resource. The suite must
    report that as NOT-OBSERVABLE, never as FAIL.
    """

    def keep_reference(self, url, *, asserted_mime, **_):
        return b"", asserted_mime or "application/octet-stream"  # no request to the resource host

    monkeypatch.setattr(Fetcher, "fetch", keep_reference)
    with ReferenceTarget() as target:
        report = run_suite(target, select="test_r08_remote")
    outcome = {r["id"]: r["outcome"] for r in report["results"]}
    assert [test for test, result in outcome.items() if result in ("FAIL", "ERROR")] == []
    for test in ("R-REM-03", "R-REM-04[other-https-origin]", "R-REM-05[unlisted-origin]", "R-REM-06", "R-REM-07",
                 "R-REM-08", "R-REM-09", "R-REM-10", "R-REM-12"):
        assert outcome[test] == "NOT-OBSERVABLE", test
    for test in ("R-REM-02", "R-REM-13", "R-REM-11"):  # refusing a URL needs no download
        assert outcome[test] == "PASS", test
    # Accepting authorized remote content is required (16.2); downloading it first is only RECOMMENDED.
    first = next(r for r in report["results"] if r["id"] == "R-REM-01")
    assert first["outcome"] == "WARN" and "Materialization is RECOMMENDED" in first["message"]
    assert {result for test, result in outcome.items() if test != "R-REM-01"} == {"PASS", "NOT-OBSERVABLE"}


# --- configuration files -------------------------------------------------------------------------


def test_spec_version_file_matches_package():
    pinned = tomllib.loads((ROOT / "SPEC_VERSION").read_text(encoding="utf-8"))
    assert pinned["commit"] == spec.SPEC_COMMIT
    assert pinned["commit_date"] == spec.SPEC_COMMIT_DATE
    assert pinned["spec_status"] == spec.SPEC_STATUS
    assert pinned["files"] == spec.SPEC_FILES


def test_example_target_loads(monkeypatch):
    monkeypatch.setenv("AHP_TOKEN_USER_A", "synthetic-example-token")
    target = load_target(ROOT / "examples" / "target.example.toml")
    assert target.discovery_origin == "https://receiver.example"
    assert target.user_a.client_id == "alpha-agent"
    assert target.user_b is None and target.second_client is None and target.resource_servers is None
    assert target.max_remote_bytes_per_resource is None and target.remote_fetch_timeout is None
    assert target.slow_fetch_wait() == target.timeout == 30.0
    monkeypatch.delenv("AHP_TOKEN_USER_A")
    with pytest.raises(ValueError, match="AHP_TOKEN_USER_A"):
        load_target(ROOT / "examples" / "target.example.toml")


def test_target_with_resource_servers(tmp_path, monkeypatch):
    monkeypatch.setenv("T_A", "synthetic-a")
    monkeypatch.setenv("T_RES", "synthetic-resource-token")
    (tmp_path / "target.toml").write_text(
        '[target]\ndiscovery_origin = "https://127.0.0.1:8443"\n'
        '[client]\nclient_id = "alpha-agent"\nclient_origin = "https://alpha.example"\ntoken_env = "T_A"\n'
        "[capabilities]\nremote_resources = true\n[limits]\nmax_decoded_bytes_per_resource = 1024\n"
        "max_remote_bytes_per_resource = 4096\nremote_fetch_timeout_seconds = 45\n"
        '[resources]\ntls_dir = "kit-tls"\nresource_port = 9443\nforeign_port = 9444\ninternal_port = 9445\n'
        'plain_port = 9446\ntoken_env = "T_RES"\n',
        encoding="utf-8",
    )
    target = load_target(tmp_path / "target.toml")
    servers = target.resource_servers
    assert servers is not None and servers.tls_dir == tmp_path / "kit-tls"
    assert servers.ports == {"resource": 9443, "foreign": 9444, "internal": 9445, "plain": 9446}
    assert servers.alias_host is None and servers.large_bytes == 64 * 1024 * 1024
    assert target.max_decoded_bytes_per_resource == 1024 and target.max_remote_bytes_per_resource == 4096
    assert target.remote_fetch_timeout == 45.0
    assert target.slow_fetch_wait() == 55.0  # the documented timeout plus a margin, when that exceeds timeout_seconds
    assert "synthetic-resource-token" in target.secrets() and "synthetic-resource-token" not in repr(target)
    text = (tmp_path / "target.toml").read_text(encoding="utf-8")
    (tmp_path / "bad.toml").write_text(text.replace("= 4096", "= 0"), encoding="utf-8")
    with pytest.raises(ValueError, match="max_remote_bytes_per_resource"):
        load_target(tmp_path / "bad.toml")


def test_example_receiver_and_sender_configs_fit_together(tmp_path, monkeypatch):
    """The two example files describe one working pair: Alpha's sender and Beta's receiver."""
    monkeypatch.setenv("BETA_TOKEN_FOR_ALPHA_USER_A", "synthetic-example-token")
    examples = tmp_path / "examples"
    examples.mkdir()
    for name in ("receiver.example.toml", "sender.example.toml"):
        (examples / name).write_text((ROOT / "examples" / name).read_text(encoding="utf-8"), encoding="utf-8")
    DevCA(tmp_path / ".ahp-dev" / "tls", persistent=True)  # what `ahp dev-ca .ahp-dev/tls` does

    config = ReceiverConfig.from_toml(examples / "receiver.example.toml")
    assert config.public_origin == "https://127.0.0.1:8443" and len(config.credentials) == 1
    assert Path(config.database) == examples / ".." / ".ahp-dev" / "beta.sqlite3"
    assert not config.inspection_endpoint and not config.faults

    sender = load_sender(examples / "sender.example.toml")
    partner = sender.partners["beta"]
    assert partner.discovery_origin == config.public_origin
    assert partner.token == "synthetic-example-token"
    assert sender.settings.client_id == config.credentials[0].client_id
    assert sender.settings.client_origin == config.credentials[0].client_origin


# --- faults, readings and coverage ------------------------------------------------------------


def test_every_fault_and_reading_has_an_expectation(reference_report):
    report, _ = reference_report
    known = _base_ids(report)
    assert set(FAULT_EXPECTATIONS) == set(RECEIVER_FAULTS) | set(SENDER_FAULTS)
    assert set(VARIANT_TESTS) == set(VARIANTS)
    for fault, tests in FAULT_EXPECTATIONS.items():
        assert set(tests) <= known, fault
        side = "S-" if fault in SENDER_FAULTS else "R-"
        assert all(test.startswith(side) for test in tests), fault
    for setting, (finding, tests) in VARIANT_TESTS.items():
        assert set(tests) <= known, setting
        assert f"## {finding}." in (ROOT / "docs" / "FINDINGS.md").read_text(encoding="utf-8"), finding


def test_coverage_map_and_test_metadata_agree(reference_report):
    report, _ = reference_report
    known = _base_ids(report)
    mapping, extra = load_map(), load_extra_tests()
    used = {test for entry in mapping.values() for test in entry.get("tests", [])}
    assert used <= known, sorted(used - known)
    assert known - used - set(extra) == set(), "every test must be listed for a statement"
    assert set(extra) <= known
    for statement_id, entry in mapping.items():
        assert entry["status"] in STATUS_TEXT, statement_id
        if entry["status"] in ("tested", "partly"):
            assert entry.get("tests"), statement_id


def test_pinned_documents_match_map_and_catalog(reference_report):
    try:
        spec_text = spec.load_pinned(spec.SPEC_FILE)
        examples_text = spec.load_pinned(spec.EXAMPLES_FILE)
    except OSError:
        pytest.skip("the pinned documents could not be downloaded")
    report, _ = reference_report
    assert check_map(extract_statements(spec_text), load_map(), _base_ids(report)) == []
    flat_spec = " ".join(spec_text.split())
    for number, label in catalog.INTEROP.items():
        assert label in flat_spec, f"16.3 no. {number} is not quoted exactly"
    for key, label in catalog.MATRIX.items():
        assert f"| {label} |" in examples_text, f"matrix row {key} is not quoted exactly"
    assert len(catalog.INTEROP) == 15 and len(catalog.MATRIX) == 15


@pytest.mark.slow
def test_meta_every_fault_caught_and_every_reading_passes():
    from ahp_kit.conformance.meta import run_meta

    result = run_meta()
    assert [f["fault"] for f in result["faults"] if not f["caught"]] == []
    assert [(f["fault"], f["errored_tests"]) for f in result["faults"] if f["errored_tests"]] == []
    assert [v["setting"] for v in result["variants"] if not v["passed"]] == []
    assert [v["setting"] for v in result["variants"] if not v["differs"]] == []
    expected = {test for tests in FAULT_EXPECTATIONS.values() for test in tests}
    assert result["must_tests_targeted"] == len(expected)  # every test a defect is aimed at failed in that run
    others = set(result["must_tests_side_effect_only"]) | set(result["must_tests_never_failed"])
    assert expected & others == set()
    assert result["must_tests_targeted"] + len(others) == result["must_tests"]
