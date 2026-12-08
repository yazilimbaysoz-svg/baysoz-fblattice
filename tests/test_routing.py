"""Unit tests for tag-routing reachability analysis.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_fblattice.model import Severity
from baysoz_fblattice.parser import parse_config
from baysoz_fblattice.rules import routing_checks


def ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


SERVICE = "[SERVICE]\n    Flush 5\n    Log_Level info\n"


def test_output_reachable_by_wildcard() -> None:
    text = (
        SERVICE
        + "[INPUT]\n    Name dummy\n    Tag kube.var.log\n    Dummy {}\n"
        + "[OUTPUT]\n    Name stdout\n    Match kube.*\n"
    )
    findings = routing_checks(parse_config(text, environ={}))
    assert "FB-ROUTE-001" not in ids(findings)
    assert "FB-ROUTE-002" not in ids(findings)


def test_unreachable_output() -> None:
    text = (
        SERVICE
        + "[INPUT]\n    Name dummy\n    Tag app.one\n    Dummy {}\n"
        + "[OUTPUT]\n    Name stdout\n    Match other.*\n"
    )
    findings = routing_checks(parse_config(text, environ={}))
    assert "FB-ROUTE-001" in ids(findings)


def test_dropped_input() -> None:
    text = (
        SERVICE
        + "[INPUT]\n    Name dummy\n    Tag app.one\n    Dummy {}\n"
        + "[OUTPUT]\n    Name stdout\n    Match other.*\n"
    )
    findings = routing_checks(parse_config(text, environ={}))
    dropped = [f for f in findings if f.rule_id == "FB-ROUTE-002"]
    assert dropped and dropped[0].severity is Severity.ERROR


def test_rewrite_tag_downgrades_drop_to_info() -> None:
    text = (
        SERVICE
        + "[INPUT]\n    Name dummy\n    Tag app.one\n    Dummy {}\n"
        + "[FILTER]\n    Name rewrite_tag\n    Match app.*\n"
        + "    Rule $level alert.$level true\n    Emitter_Name re_emitted\n"
        + "[OUTPUT]\n    Name stdout\n    Match alert.*\n"
    )
    findings = routing_checks(parse_config(text, environ={}))
    dropped = [f for f in findings if f.rule_id == "FB-ROUTE-002"]
    assert dropped and dropped[0].severity is Severity.INFO


def test_ineffective_filter() -> None:
    text = (
        SERVICE
        + "[INPUT]\n    Name dummy\n    Tag app.one\n    Dummy {}\n"
        + "[FILTER]\n    Name grep\n    Match other.*\n    Regex x y\n"
        + "[OUTPUT]\n    Name stdout\n    Match app.*\n"
    )
    findings = routing_checks(parse_config(text, environ={}))
    assert "FB-ROUTE-003" in ids(findings)


def test_invalid_match_regex() -> None:
    text = (
        SERVICE
        + "[INPUT]\n    Name dummy\n    Tag app.one\n    Dummy {}\n"
        + "[OUTPUT]\n    Name stdout\n    Match_Regex (\n"
    )
    findings = routing_checks(parse_config(text, environ={}))
    assert "FB-ROUTE-004" in ids(findings)


def test_input_without_tag() -> None:
    text = SERVICE + "[INPUT]\n    Name dummy\n    Dummy {}\n"
    findings = routing_checks(parse_config(text, environ={}))
    assert "FB-ROUTE-005" in ids(findings)


def test_duplicate_output_target() -> None:
    text = (
        SERVICE
        + "[INPUT]\n    Name dummy\n    Tag app.one\n    Dummy {}\n"
        + "[OUTPUT]\n    Name stdout\n    Match app.*\n"
        + "[OUTPUT]\n    Name stdout\n    Match app.*\n"
    )
    findings = routing_checks(parse_config(text, environ={}))
    assert "FB-ROUTE-006" in ids(findings)


def test_no_input_section() -> None:
    text = SERVICE + "[OUTPUT]\n    Name stdout\n    Match *\n"
    findings = routing_checks(parse_config(text, environ={}))
    assert "FB-ROUTE-007" in ids(findings)
