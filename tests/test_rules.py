"""Unit tests for conformance rules.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_fblattice.parser import parse_config
from baysoz_fblattice.rules import ALL_CHECKS, section_checks, service_checks


def ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


def test_missing_service_section() -> None:
    config = parse_config("[INPUT]\n    Name dummy\n    Tag t\n    Dummy {}\n", environ={})
    assert "FB-CONF-001" in ids(service_checks(config))


def test_invalid_flush_and_log_level() -> None:
    text = "[SERVICE]\n    Flush 0\n    Log_Level verbose\n"
    config = parse_config(text, environ={})
    found = ids(service_checks(config))
    assert {"FB-CONF-002", "FB-CONF-003"} <= found


def test_multiple_service_sections() -> None:
    text = "[SERVICE]\n    Flush 5\n[SERVICE]\n    Flush 6\n"
    config = parse_config(text, environ={})
    assert "FB-CONF-019" in ids(service_checks(config))


def test_missing_plugin_name() -> None:
    config = parse_config("[INPUT]\n    Tag t\n", environ={})
    assert "FB-CONF-006" in ids(section_checks(config))


def test_unknown_plugin() -> None:
    config = parse_config("[OUTPUT]\n    Name imaginary\n    Match *\n", environ={})
    assert "FB-CONF-007" in ids(section_checks(config))


def test_missing_required_parameter() -> None:
    config = parse_config("[OUTPUT]\n    Name es\n    Match *\n", environ={})
    assert "FB-CONF-008" in ids(section_checks(config))


def test_invalid_numeric_parameter() -> None:
    config = parse_config("[INPUT]\n    Name tcp\n    Port nine\n    Tag t\n", environ={})
    assert "FB-CONF-009" in ids(section_checks(config))


def test_numeric_out_of_range() -> None:
    text = "[OUTPUT]\n    Name es\n    Match *\n    Host h\n    Port 99999\n"
    config = parse_config(text, environ={})
    assert "FB-CONF-009" in ids(section_checks(config))


def test_invalid_boolean_parameter() -> None:
    config = parse_config(
        "[FILTER]\n    Name kubernetes\n    Match *\n    Merge_Log maybe\n", environ={}
    )
    assert "FB-CONF-010" in ids(section_checks(config))


def test_invalid_enum_parameter() -> None:
    config = parse_config("[OUTPUT]\n    Name stdout\n    Match *\n    Format alien\n", environ={})
    assert "FB-CONF-011" in ids(section_checks(config))


def test_missing_match() -> None:
    config = parse_config("[OUTPUT]\n    Name stdout\n", environ={})
    assert "FB-CONF-012" in ids(ALL_CHECKS(config))


def test_conflicting_match_and_regex() -> None:
    text = "[OUTPUT]\n    Name stdout\n    Match *\n    Match_Regex app.*\n"
    config = parse_config(text, environ={})
    assert "FB-CONF-013" in ids(ALL_CHECKS(config))


def test_deprecated_alias() -> None:
    text = "[OUTPUT]\n    Name elasticsearch\n    Match *\n    Host h\n"
    config = parse_config(text, environ={})
    assert "FB-CONF-014" in ids(section_checks(config))


def test_duplicate_key() -> None:
    config = parse_config("[SERVICE]\n    Flush 5\n    Flush 6\n", environ={})
    assert "FB-CONF-015" in ids(section_checks(config))


def test_invalid_size_parameter() -> None:
    config = parse_config(
        "[INPUT]\n    Name tail\n    Path /x\n    Tag t\n    Mem_Buf_Limit huge\n",
        environ={},
    )
    assert "FB-CONF-018" in ids(section_checks(config))


def test_multiline_filter_requires_parser() -> None:
    config = parse_config("[FILTER]\n    Name multiline\n    Match *\n", environ={})
    assert "FB-CONF-008" in ids(section_checks(config))
