"""COVERAGE.md: every MUST and SHOULD statement of the pinned specification, and what covers it.

The spec text is read from the pinned commit (downloaded or from a local copy)
and checked against the SHA-256 in SPEC_VERSION. Statements are numbered per
section in document order, so their IDs are stable for the pinned commit. The
mapping from statement to tests lives in coverage_map.toml, next to the reason
for every statement that no test covers. It is checked against the test
metadata in both directions: every statement needs an entry, every test ID in
the map must exist in the suite, and every test of the suite must be listed for
at least one statement.

The document quotes only the first words of each statement and links to the
line at the pinned commit; it does not copy the specification.
"""

from __future__ import annotations

import re
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..spec import SPEC_COMMIT, SPEC_FILE, SPEC_URL, load_pinned

LINE_URL = f"{SPEC_URL}#L"
MAP_FILE = Path(__file__).with_name("coverage_map.toml")

KEYWORDS = re.compile(r"\b(MUST NOT|MUST|REQUIRED|SHALL NOT|SHALL|SHOULD NOT|SHOULD|NOT RECOMMENDED|RECOMMENDED)\b")
LEVEL = {
    "MUST": "MUST", "MUST NOT": "MUST", "REQUIRED": "MUST", "SHALL": "MUST", "SHALL NOT": "MUST",
    "SHOULD": "SHOULD", "SHOULD NOT": "SHOULD", "RECOMMENDED": "SHOULD", "NOT RECOMMENDED": "SHOULD",
}
SKIP_SECTIONS = {"2", "17"}  # requirements language and references define, not require
SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\[(])")


@dataclass(frozen=True)
class Statement:
    id: str
    section: str
    line: int
    level: str
    keywords: tuple[str, ...]
    text: str

    def excerpt(self, words: int = 12) -> str:
        parts = re.sub(r"[`*]", "", self.text).split()
        return " ".join(parts[:words]) + (" ..." if len(parts) > words else "")


def load_spec(local: Path | None = None) -> str:
    return load_pinned(SPEC_FILE, local)


def _blocks(text: str) -> list[tuple[int, str, str]]:
    """Split markdown into (line, kind, text) blocks: paragraph, item or row. Code blocks are skipped."""
    blocks: list[tuple[int, str, str]] = []
    current: list[str] = []
    start = 0
    kind = "paragraph"
    in_code = False

    def flush() -> None:
        nonlocal current
        if current:
            blocks.append((start, kind, " ".join(s.strip() for s in current)))
        current = []

    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            flush()
            in_code = not in_code
            continue
        if in_code:
            continue
        if not stripped:
            flush()
            continue
        if stripped.startswith("#"):
            flush()
            blocks.append((number, "heading", stripped))
            continue
        if stripped.startswith("|"):
            flush()
            blocks.append((number, "row", stripped))
            continue
        if re.match(r"(- |\d+\. )", stripped):
            flush()
            start, kind, current = number, "item", [re.sub(r"^(- |\d+\. )", "", stripped)]
            continue
        if not current:
            start, kind = number, "paragraph"
        current.append(stripped)
    flush()
    return blocks


def extract_statements(text: str) -> list[Statement]:
    statements: list[Statement] = []
    counters: dict[str, int] = {}
    section = ""
    lead: tuple[str, ...] = ()  # keywords of a lead-in sentence ending in ":" for the items that follow

    def add(line: int, text_: str, keywords: tuple[str, ...]) -> None:
        if not section or section.split(".")[0] in SKIP_SECTIONS:
            return
        counters[section] = counters.get(section, 0) + 1
        level = "MUST" if any(LEVEL[k] == "MUST" for k in keywords) else "SHOULD"
        statements.append(Statement(f"{section}-{counters[section]:02d}", section, line, level, keywords, text_))

    for line, kind, block in _blocks(text):
        if kind == "heading":
            match = re.match(r"#+\s+(\d+(?:\.\d+)*)\.?\s", block)
            if match:
                section = match.group(1)
            lead = ()
            continue
        if kind == "row":
            cells = [c.strip() for c in block.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells if c):
                continue
            found = tuple(dict.fromkeys(KEYWORDS.findall(block)))
            if found and not block.startswith("| HTTP field"):
                add(line, block, found)
            elif lead and not cells[0].startswith(("Status", "HTTP field")):
                add(line, block, lead)
            continue
        found = tuple(dict.fromkeys(KEYWORDS.findall(block)))
        if kind == "item" and lead:
            add(line, block, tuple(dict.fromkeys(lead + found)))
            continue
        lead = ()
        for sentence in SENTENCE_END.split(block):
            keywords = tuple(dict.fromkeys(KEYWORDS.findall(sentence)))
            if keywords:
                add(line, sentence, keywords)
        if block.rstrip().endswith(":") and found:
            lead = tuple(dict.fromkeys(KEYWORDS.findall(SENTENCE_END.split(block)[-1]))) or found
    return statements


EXTRA_TABLE = "tests_without_statement"


def load_map() -> dict[str, dict[str, Any]]:
    """Statement ID -> {status, tests, note}."""
    with open(MAP_FILE, "rb") as handle:
        raw = tomllib.load(handle)
    raw.pop(EXTRA_TABLE, None)
    return raw


def load_extra_tests() -> dict[str, str]:
    """Tests that belong to no listed statement, each with the reason."""
    with open(MAP_FILE, "rb") as handle:
        return dict(tomllib.load(handle).get(EXTRA_TABLE, {}))


STATUS_TEXT = {
    "tested": "tested",
    "partly": "partly tested",
    "sender": "sender obligation",
    "not-observable": "not observable from outside",
    "out-of-scope": "outside the protocol run",
    "informative": "describes, does not require",
    "not-covered": "not covered",
}


def check_map(statements: list[Statement], mapping: dict[str, dict[str, Any]], known_tests: set[str]) -> list[str]:
    problems = []
    ids = {s.id for s in statements}
    for s in statements:
        entry = mapping.get(s.id)
        if entry is None:
            problems.append(f"{s.id} has no entry in coverage_map.toml")
            continue
        if entry.get("status") not in STATUS_TEXT:
            problems.append(f"{s.id}: unknown status {entry.get('status')!r}")
        for test in entry.get("tests", []):
            if test not in known_tests:
                problems.append(f"{s.id}: unknown test {test}")
        if entry.get("status") in ("tested", "partly") and not entry.get("tests"):
            problems.append(f"{s.id}: status {entry['status']} needs tests")
    for extra in set(mapping) - ids:
        problems.append(f"coverage_map.toml has an entry for unknown statement {extra}")
    used = {test for entry in mapping.values() for test in entry.get("tests", [])}
    extra_tests = load_extra_tests()
    for test in sorted(set(extra_tests) - known_tests):
        problems.append(f"{EXTRA_TABLE}: unknown test {test}")
    for orphan in sorted(known_tests - used - set(extra_tests)):
        problems.append(f"test {orphan} is not listed for any statement")
    return problems


def render(statements: list[Statement], mapping: dict[str, dict[str, Any]]) -> str:
    counts = Counter(mapping[s.id]["status"] for s in statements)
    must = [s for s in statements if s.level == "MUST"]
    must_tested = sum(1 for s in must if mapping[s.id]["status"] in ("tested", "partly"))
    lines = [
        "# Coverage of the AHP v1 specification",
        "",
        "Generated by `python -m ahp_kit.conformance.coverage` from the pinned specification "
        f"(commit `{SPEC_COMMIT[:7]}`). Each row is one statement with MUST, SHOULD, REQUIRED, "
        "SHALL or RECOMMENDED, numbered per section. The excerpt shows the first words; the link opens "
        "the full sentence at the pinned commit. Statements in sections 2 and 17 only define terms.",
        "",
        f"**{len(statements)} statements**, {len(must)} at MUST level. "
        f"{must_tested} of the MUST statements are tested at least in part by the suite.",
        "",
        "| Status | Statements |",
        "| --- | ---: |",
    ]
    for status, label in STATUS_TEXT.items():
        lines.append(f"| {label} | {counts.get(status, 0)} |")
    lines += ["", "| ID | Level | Statement (excerpt) | Covered by | Note |", "| --- | --- | --- | --- | --- |"]
    for s in statements:
        entry = mapping[s.id]
        covered = ", ".join(entry.get("tests", [])) or STATUS_TEXT[entry["status"]]
        if entry.get("tests") and entry["status"] != "tested":
            covered = f"{STATUS_TEXT[entry['status']]}: {covered}"
        note = entry.get("note", "")
        lines.append(f"| [{s.id}]({LINE_URL}{s.line}) | {s.level} | {s.excerpt()} | {covered} | {note} |")
    extra_tests = load_extra_tests()
    if extra_tests:
        lines += ["", "## Tests that belong to no listed statement", ""]
        lines += [f"- {test}: {reason}" for test, reason in sorted(extra_tests.items())]
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse

    from .reference import ReferenceTarget
    from .runner import run_suite

    parser = argparse.ArgumentParser(description="Generate docs/COVERAGE.md")
    parser.add_argument("--spec", type=Path, help="local copy of the pinned spec (default: download it)")
    parser.add_argument("--out", type=Path, default=Path("docs/COVERAGE.md"))
    parser.add_argument("--list", action="store_true", help="only print the extracted statements")
    args = parser.parse_args(argv)
    statements = extract_statements(load_spec(args.spec))
    if args.list:
        for s in statements:
            print(f"{s.id}\t{s.level}\tL{s.line}\t{s.text[:150]}")
        return 0
    reference = ReferenceTarget()
    with reference as target:
        report = run_suite(target, sender=reference.sender_context)
    known = {r["id"].split("[", 1)[0] for r in report["results"]}
    mapping = load_map()
    problems = check_map(statements, mapping, known)
    if problems:
        print("\n".join(problems))
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(statements, mapping), encoding="utf-8", newline="\n")
    print(f"wrote {args.out} ({len(statements)} statements)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
