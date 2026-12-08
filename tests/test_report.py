"""Tests for the text, JSON and SARIF report renderers.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_fblattice import CONTACT, VENDOR
from baysoz_fblattice.engine import analyze
from baysoz_fblattice.registry import RULE_CATALOG
from baysoz_fblattice.report import render_json, render_sarif, render_text, to_dict

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CLEAN = EXAMPLES / "fluent-bit.conf"
ADVERSARIAL = EXAMPLES / "adversarial.conf"


def test_json_payload_shape() -> None:
    analysis = analyze(ADVERSARIAL)
    payload = to_dict(analysis)
    assert payload["tool"] == "fblattice"
    assert payload["vendor"] == VENDOR
    assert payload["contact"] == CONTACT
    assert payload["result"] == "fail"
    assert payload["summary"]["total"] == len(payload["findings"])
    assert payload["findings"]


def test_json_is_strictly_valid() -> None:
    analysis = analyze(ADVERSARIAL)
    document = json.loads(render_json(analysis))
    assert document["version"]
    assert isinstance(document["findings"], list)


def test_json_is_deterministic() -> None:
    analysis = analyze(ADVERSARIAL)
    assert render_json(analysis) == render_json(analysis)


def test_clean_analysis_passes() -> None:
    analysis = analyze(CLEAN)
    assert analysis.summary.total == 0
    payload = to_dict(analysis)
    assert payload["result"] == "pass"


def test_sarif_structure() -> None:
    analysis = analyze(ADVERSARIAL)
    document = json.loads(render_sarif(analysis))
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "fblattice"
    assert driver["organization"] == VENDOR
    known = {rule["id"] for rule in driver["rules"]}
    assert set(RULE_CATALOG) <= known
    for result in run["results"]:
        assert result["ruleId"] in known
        assert result["level"] in {"error", "warning", "note"}
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_sarif_is_deterministic() -> None:
    analysis = analyze(ADVERSARIAL)
    assert render_sarif(analysis) == render_sarif(analysis)


def test_text_contains_attribution_and_summary() -> None:
    analysis = analyze(ADVERSARIAL)
    text = render_text(analysis)
    assert VENDOR in text
    assert CONTACT in text
    assert "Summary:" in text
    assert "FAIL" in text


def test_text_clean_reports_pass() -> None:
    analysis = analyze(CLEAN)
    text = render_text(analysis)
    assert "No findings" in text
    assert "PASS" in text
