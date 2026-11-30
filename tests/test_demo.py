"""The offline demo runs end to end: two transfers, one thread, the same local task on both sides."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_offline_demo(tmp_path, capsys):
    spec = importlib.util.spec_from_file_location("handoff_demo", ROOT / "demo" / "handoff_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main(["--out", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "one thread ID across both products: True" in output
    assert "two transfers, two keys: True" in output
    assert "transferred: 3 (user, assistant, user)" in output
    beta_page = (tmp_path / "continuation-beta.html").read_text(encoding="utf-8")
    assert "untrusted" in beta_page and "synthetic-decision.txt" in beta_page
