"""Deterministic text, JSON and SARIF 2.1.0 report renderers.

All renderers are pure functions of the :class:`Analysis` and never embed a
timestamp, so two runs over the same input produce byte-identical output.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
import os

from . import CONTACT, PROJECT_URL, VENDOR, __version__
from .engine import Analysis, Summary
from .model import Severity
from .registry import RULE_CATALOG, RuleMeta

__all__ = ["render_json", "render_sarif", "render_text", "to_dict"]

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_NAME = "fblattice"


def _display(file: str, base: str) -> str:
    if not file:
        return "<config>"
    try:
        relative = os.path.relpath(file, base)
    except ValueError:  # pragma: no cover - different drives on Windows
        return file
    if relative.startswith(".."):
        return file
    return relative.replace(os.sep, "/")


def _severity_label(severity: Severity) -> str:
    return severity.value


def to_dict(analysis: Analysis, base: str | None = None) -> dict[str, object]:
    """Build the machine-readable JSON payload for an analysis."""
    root = base if base is not None else os.getcwd()
    summary = analysis.summary
    findings = [
        {
            "ruleId": finding.rule_id,
            "title": finding.title,
            "severity": finding.severity.value,
            "category": finding.category,
            "message": finding.message,
            "file": _display(finding.file, root),
            "line": finding.line,
            "hint": finding.hint,
        }
        for finding in analysis.findings
    ]
    return {
        "tool": _TOOL_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "contact": CONTACT,
        "project": PROJECT_URL,
        "files": sorted(_display(path, root) for path in analysis.files),
        "sections": analysis.section_counts(),
        "findings": findings,
        "summary": {
            "error": summary.error,
            "warning": summary.warning,
            "info": summary.info,
            "total": summary.total,
        },
        "result": "pass" if summary.total == 0 else "fail",
    }


def render_json(analysis: Analysis, base: str | None = None) -> str:
    """Render the analysis as deterministic, strictly valid JSON."""
    return json.dumps(to_dict(analysis, base), indent=2, ensure_ascii=False) + "\n"


def render_text(analysis: Analysis, base: str | None = None) -> str:
    """Render the analysis as a human-readable CI log block."""
    root = base if base is not None else os.getcwd()
    summary = analysis.summary
    lines: list[str] = []
    lines.append(
        f"{_TOOL_NAME} {__version__} — Fluent Bit configuration conformance, "
        "routing & security oracle"
    )
    lines.append(f"{VENDOR} <{CONTACT}> — {PROJECT_URL}")
    lines.append("")
    lines.append(f"Files scanned: {len(analysis.files)}")
    if analysis.section_counts():
        rendered = " ".join(
            f"{kind}={count}" for kind, count in analysis.section_counts().items()
        )
        lines.append(f"Sections: {rendered}")
    lines.append("")

    if not analysis.findings:
        lines.append("No findings. Every conformance, routing and security check passed.")
    else:
        for finding in analysis.findings:
            lines.append(
                f"[{_severity_label(finding.severity).upper()}] {finding.rule_id} "
                f"({finding.category}) {_display(finding.file, root)}:{finding.line}"
            )
            lines.append(f"  {finding.message}")
            if finding.hint:
                lines.append(f"  hint: {finding.hint}")
            lines.append("")

    verdict = "PASS" if summary.total == 0 else "FAIL"
    lines.append(
        f"Summary: {summary.error} error(s), {summary.warning} warning(s), "
        f"{summary.info} info — {verdict}"
    )
    return "\n".join(lines) + "\n"


def _rule_descriptor(meta: RuleMeta) -> dict[str, object]:
    return {
        "id": meta.rule_id,
        "name": meta.title.replace(" ", ""),
        "shortDescription": {"text": meta.title},
        "fullDescription": {"text": meta.description},
        "defaultConfiguration": {"level": meta.severity.sarif_level},
        "properties": {
            "category": meta.category,
            "severity": meta.severity.value,
            "tags": list(meta.tags),
        },
    }


def render_sarif(analysis: Analysis, base: str | None = None) -> str:
    """Render a SARIF 2.1.0 document consumable by GitHub code scanning."""
    root = base if base is not None else os.getcwd()
    ordered_meta = [RULE_CATALOG[rule_id] for rule_id in sorted(RULE_CATALOG)]
    rule_index = {meta.rule_id: index for index, meta in enumerate(ordered_meta)}

    results: list[dict[str, object]] = []
    for finding in analysis.findings:
        result: dict[str, object] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_index.get(finding.rule_id, -1),
            "level": finding.severity.sarif_level,
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": _display(finding.file, root),
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {"startLine": max(1, finding.line)},
                    }
                }
            ],
            "properties": {
                "severity": finding.severity.value,
                "category": finding.category,
                "hint": finding.hint,
            },
        }
        results.append(result)

    document = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL_NAME,
                        "fullName": "baysoz-fblattice",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": PROJECT_URL,
                        "organization": VENDOR,
                        "rules": [_rule_descriptor(meta) for meta in ordered_meta],
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///"}},
                "results": results,
                "properties": {
                    "vendor": VENDOR,
                    "contact": CONTACT,
                    "summary": _summary_payload(analysis.summary),
                },
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _summary_payload(summary: Summary) -> dict[str, int]:
    return {
        "error": summary.error,
        "warning": summary.warning,
        "info": summary.info,
        "total": summary.total,
    }
