"""Unit tests for the security rule family.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_fblattice.parser import parse_config
from baysoz_fblattice.rules import security_checks


def ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


def _literal() -> str:
    return "s3cr3t" + "-value" + "-123"


def test_literal_credential_is_flagged() -> None:
    payload = _literal()
    text = f"[OUTPUT]\n    Name es\n    Match *\n    Host h\n    Password {payload}\n"
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-001" in ids(findings)


def test_environment_reference_is_not_flagged() -> None:
    text = "[OUTPUT]\n    Name es\n    Match *\n    Host h\n    Password ${FB_ES_PASSWORD}\n"
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-001" not in ids(findings)


def test_tls_verify_disabled() -> None:
    text = "[OUTPUT]\n    Name es\n    Match *\n    Host h\n    tls.verify Off\n"
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-002" in ids(findings)


def test_insecure_skip_verify_enabled() -> None:
    text = "[OUTPUT]\n    Name es\n    Match *\n    Host h\n    insecure_skip_verify On\n"
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-002" in ids(findings)


def test_forward_output_without_tls() -> None:
    text = "[OUTPUT]\n    Name forward\n    Match *\n    Host h\n    Port 24224\n"
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-003" in ids(findings)


def test_forward_output_with_tls_is_clean() -> None:
    text = (
        "[OUTPUT]\n    Name forward\n    Match *\n    Host h\n    Port 24224\n"
        "    tls On\n    tls.verify On\n"
    )
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-003" not in ids(findings)


def test_exposed_listener_without_tls_or_auth() -> None:
    text = "[INPUT]\n    Name forward\n    Port 24224\n    Listen 0.0.0.0\n    Tag in\n"
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-004" in ids(findings)


def test_listener_with_shared_key_is_not_flagged() -> None:
    text = (
        "[INPUT]\n    Name forward\n    Port 24224\n    Listen 0.0.0.0\n"
        "    Tag in\n    Shared_Key ${FB_KEY}\n"
    )
    findings = security_checks(parse_config(text, environ={}))
    assert "FB-SEC-004" not in ids(findings)
