"""End-to-end tests for the command line interface.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_fblattice import CONTACT, VENDOR
from baysoz_fblattice.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CLEAN = EXAMPLES / "fluent-bit.conf"
ADVERSARIAL = EXAMPLES / "adversarial.conf"


def test_version_attribution(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert VENDOR in out
    assert CONTACT in out


def test_help_attribution(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert VENDOR in out
    assert CONTACT in out


def test_no_arguments_prints_help(capsys) -> None:
    assert main([]) == 0
    assert "fblattice" in capsys.readouterr().out


def test_clean_check_passes(capsys) -> None:
    code = main(["check", str(CLEAN), "--fail-on", "warning"])
    assert code == 0
    out = capsys.readouterr().out
    assert "No findings" in out


def test_adversarial_check_fails(capsys) -> None:
    code = main(["check", str(ADVERSARIAL)])
    assert code == 1
    out = capsys.readouterr().out
    assert "FB-ROUTE" in out or "FB-CONF" in out


def test_json_format(capsys) -> None:
    code = main(["check", str(ADVERSARIAL), "--format", "json", "--fail-on", "none"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "fblattice"
    assert payload["findings"]


def test_sarif_format(capsys) -> None:
    code = main(["check", str(ADVERSARIAL), "--format", "sarif", "--fail-on", "none"])
    assert code == 0
    document = json.loads(capsys.readouterr().out)
    assert document["version"] == "2.1.0"


def test_default_subcommand_injection(capsys) -> None:
    code = main([str(CLEAN)])
    assert code == 0
    assert "fblattice" in capsys.readouterr().out


def test_fail_on_none_always_passes(capsys) -> None:
    code = main(["check", str(ADVERSARIAL), "--fail-on", "none"])
    assert code == 0
    capsys.readouterr()


def test_missing_path_fails(tmp_path, capsys) -> None:
    code = main(["check", str(tmp_path / "absent.conf")])
    assert code == 1
    assert "FB-CONF-017" in capsys.readouterr().out


def test_empty_directory_is_usage_error(tmp_path, capsys) -> None:
    code = main(["check", str(tmp_path)])
    assert code == 2
    assert "no Fluent Bit configuration" in capsys.readouterr().err


def test_output_file(tmp_path, capsys) -> None:
    target = tmp_path / "report.json"
    code = main(
        [
            "check",
            str(ADVERSARIAL),
            "--format",
            "json",
            "--output",
            str(target),
            "--fail-on",
            "none",
        ]
    )
    assert code == 0
    assert target.exists()
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["tool"] == "fblattice"
    capsys.readouterr()


def test_rules_text(capsys) -> None:
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "FB-CONF-001" in out
    assert VENDOR in out


def test_rules_json(capsys) -> None:
    assert main(["rules", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "fblattice"
    assert len(payload["rules"]) >= 25


def test_version_subcommand(capsys) -> None:
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert "fblattice" in out
    assert CONTACT in out
