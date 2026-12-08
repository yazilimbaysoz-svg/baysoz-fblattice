"""Unit tests for the Fluent Bit configuration parser.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_fblattice.parser import parse_config, parse_file, substitute_variables


def rule_ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


def test_parses_sections_and_entries() -> None:
    text = """
[SERVICE]
    Flush 5

[INPUT]
    Name tail
    Path /var/log/app.log
"""
    config = parse_config(text, environ={})
    assert [section.kind for section in config.sections] == ["SERVICE", "INPUT"]
    input_section = config.by_kind("INPUT")[0]
    assert input_section.get("name") == "tail"
    assert input_section.entry("path").line == 7


def test_comments_and_blank_lines_are_ignored() -> None:
    text = "# leading comment\n\n[SERVICE]\n   # inline comment line\n    Flush 5\n"
    config = parse_config(text, environ={})
    service = config.by_kind("SERVICE")[0]
    assert service.get("flush") == "5"
    assert not config.parse_findings


def test_environment_substitution() -> None:
    value, missing = substitute_variables(
        "prefix-${REGION}-suffix", {}, {"REGION": "eu"}
    )
    assert value == "prefix-eu-suffix"
    assert missing == []


def test_environment_default_and_missing() -> None:
    value, missing = substitute_variables("${HOST:-localhost}", {}, {})
    assert value == "localhost"
    assert missing == []
    value, missing = substitute_variables("${ABSENT}", {}, {})
    assert value == ""
    assert missing == ["ABSENT"]


def test_undefined_variable_emits_finding() -> None:
    config = parse_config("[OUTPUT]\n    Name stdout\n    Match ${NOPE}\n", environ={})
    assert "FB-CONF-016" in rule_ids(config.parse_findings)


def test_set_variable_and_override() -> None:
    text = "@SET REGION eu-west\n[OUTPUT]\n    Name stdout\n    Match ${REGION}\n"
    config = parse_config(text, environ={"REGION": "us"})
    output = config.by_kind("OUTPUT")[0]
    assert output.get("match") == "eu-west"


def test_include_is_followed(tmp_path) -> None:
    included = tmp_path / "inputs.conf"
    included.write_text(
        "[INPUT]\n    Name dummy\n    Tag t\n    Dummy {}\n", encoding="utf-8"
    )
    root = tmp_path / "fluent-bit.conf"
    root.write_text(
        "@INCLUDE inputs.conf\n[OUTPUT]\n    Name stdout\n    Match *\n",
        encoding="utf-8",
    )
    config = parse_file(root, environ={})
    assert {section.kind for section in config.sections} == {"INPUT", "OUTPUT"}
    assert str(root) in config.files


def test_missing_include_emits_finding(tmp_path) -> None:
    root = tmp_path / "fluent-bit.conf"
    root.write_text("@INCLUDE does-not-exist.conf\n[SERVICE]\n    Flush 5\n", encoding="utf-8")
    config = parse_file(root, environ={})
    assert "FB-CONF-017" in rule_ids(config.parse_findings)


def test_include_cycle_detected(tmp_path) -> None:
    first = tmp_path / "a.conf"
    second = tmp_path / "b.conf"
    first.write_text("@INCLUDE b.conf\n[SERVICE]\n    Flush 5\n", encoding="utf-8")
    second.write_text(
        "@INCLUDE a.conf\n[INPUT]\n    Name dummy\n    Tag t\n    Dummy {}\n",
        encoding="utf-8",
    )
    config = parse_file(first, environ={})
    assert "FB-CONF-017" in rule_ids(config.parse_findings)


def test_malformed_section_header() -> None:
    config = parse_config("[INPUT\n    Name tail\n", environ={})
    assert "FB-CONF-004" in rule_ids(config.parse_findings)


def test_unknown_section_header() -> None:
    config = parse_config("[WEIRD]\n    Key value\n", environ={})
    assert "FB-CONF-004" in rule_ids(config.parse_findings)


def test_directive_outside_section() -> None:
    config = parse_config("Name tail\n[SERVICE]\n    Flush 5\n", environ={})
    assert "FB-CONF-005" in rule_ids(config.parse_findings)
