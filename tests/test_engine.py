"""Tests for engine discovery and orchestration.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

from baysoz_fblattice.engine import Analysis, analyze, analyze_paths, discover_roots

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_clean_example_has_no_findings() -> None:
    analysis = analyze(EXAMPLES / "fluent-bit.conf")
    assert analysis.summary.total == 0
    assert analysis.files


def test_adversarial_example_fails() -> None:
    analysis = analyze(EXAMPLES / "adversarial.conf")
    assert analysis.summary.error >= 1
    ids = {finding.rule_id for finding in analysis.findings}
    assert {"FB-CONF-002", "FB-CONF-003", "FB-ROUTE-003"} <= ids


def test_directory_discovery_skips_parser_only_files(tmp_path) -> None:
    (tmp_path / "app.conf").write_text(
        "[SERVICE]\n    Flush 5\n[INPUT]\n    Name dummy\n    Tag t\n    Dummy {}\n"
        "[OUTPUT]\n    Name stdout\n    Match *\n",
        encoding="utf-8",
    )
    (tmp_path / "parsers.conf").write_text(
        "[PARSER]\n    Name json\n    Format json\n", encoding="utf-8"
    )
    roots = discover_roots([tmp_path])
    assert [root.name for root in roots] == ["app.conf"]


def test_directory_prefers_fluent_bit_roots(tmp_path) -> None:
    (tmp_path / "fluent-bit.conf").write_text(
        "[SERVICE]\n    Flush 5\n", encoding="utf-8"
    )
    (tmp_path / "extra.conf").write_text(
        "[INPUT]\n    Name dummy\n    Tag t\n    Dummy {}\n", encoding="utf-8"
    )
    roots = discover_roots([tmp_path])
    assert [root.name for root in roots] == ["fluent-bit.conf"]


def test_missing_path_is_reported(tmp_path) -> None:
    missing = tmp_path / "absent.conf"
    analysis = analyze_paths([missing])
    assert any(finding.rule_id == "FB-CONF-017" for finding in analysis.findings)


def test_merge_deduplicates_findings() -> None:
    analysis = analyze(EXAMPLES / "adversarial.conf")
    merged = Analysis()
    merged.merge(analysis)
    merged.merge(analysis)
    assert len(merged.findings) == len(analysis.findings)


def test_section_counts_are_sorted() -> None:
    analysis = analyze(EXAMPLES / "fluent-bit.conf")
    counts = analysis.section_counts()
    assert list(counts) == sorted(counts)
    assert counts["SERVICE"] == 1
