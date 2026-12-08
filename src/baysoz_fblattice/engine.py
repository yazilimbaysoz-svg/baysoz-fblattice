"""Analysis orchestration: discovery, parsing and rule evaluation.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .model import Config, Finding, Section, Severity
from .parser import parse_file
from .rules import ALL_CHECKS

__all__ = ["Analysis", "Summary", "analyze", "analyze_paths", "discover_roots"]


@dataclass(frozen=True, slots=True)
class Summary:
    """Aggregate finding counts used by every reporter."""

    error: int = 0
    warning: int = 0
    info: int = 0

    @property
    def total(self) -> int:
        return self.error + self.warning + self.info


def _summarise(findings: list[Finding]) -> Summary:
    error = sum(1 for finding in findings if finding.severity is Severity.ERROR)
    warning = sum(1 for finding in findings if finding.severity is Severity.WARNING)
    info = sum(1 for finding in findings if finding.severity is Severity.INFO)
    return Summary(error=error, warning=warning, info=info)


@dataclass(slots=True)
class Analysis:
    """The complete outcome of analysing one or more configuration roots."""

    files: list[str] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def summary(self) -> Summary:
        return _summarise(self.findings)

    def section_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for section in self.sections:
            counts[section.kind.upper()] = counts.get(section.kind.upper(), 0) + 1
        return dict(sorted(counts.items()))

    def merge(self, other: "Analysis") -> None:
        for path in other.files:
            if path not in self.files:
                self.files.append(path)
        self.sections.extend(other.sections)
        seen = {
            (
                finding.rule_id,
                finding.file,
                finding.line,
                finding.message,
            )
            for finding in self.findings
        }
        for finding in other.findings:
            identity = (finding.rule_id, finding.file, finding.line, finding.message)
            if identity not in seen:
                self.findings.append(finding)
                seen.add(identity)
        self.findings.sort(key=Finding.sort_key)


def analyze(path: str | os.PathLike[str]) -> Analysis:
    """Parse and analyse a single configuration file (including includes)."""
    config: Config = parse_file(path)
    findings = ALL_CHECKS(config)
    return Analysis(files=list(config.files), sections=list(config.sections), findings=findings)


def _looks_like_pipeline(path: Path) -> bool:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    upper = text.upper()
    return any(
        marker in upper
        for marker in ("[SERVICE]", "[INPUT]", "[FILTER]", "[OUTPUT]")
    )


def discover_roots(paths: list[str | os.PathLike[str]]) -> list[Path]:
    """Resolve the list of candidate configuration roots from user arguments.

    A directory is expanded to ``*.conf`` files that actually declare a pipeline
    section, so helper files such as ``parsers.conf`` are not analysed as
    standalone pipelines. A directory containing ``fluent-bit*.conf`` roots is
    limited to those roots to avoid duplicate analysis.
    """
    roots: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            primary = sorted(path.rglob("fluent-bit*.conf"))
            candidates = primary if primary else sorted(path.rglob("*.conf"))
            for candidate in candidates:
                if candidate.is_file() and _looks_like_pipeline(candidate):
                    roots.append(candidate)
        else:
            roots.append(path)

    unique: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        key = str(root.resolve()) if root.exists() else str(root)
        if key not in seen:
            seen.add(key)
            unique.append(root)
    return unique


def analyze_paths(paths: list[str | os.PathLike[str]]) -> Analysis:
    """Analyse every discovered root and merge the results deterministically."""
    roots = discover_roots(paths)
    combined = Analysis()
    for root in roots:
        if not root.exists():
            combined.findings.append(
                Finding(
                    rule_id="FB-CONF-017",
                    severity=Severity.ERROR,
                    category="conformance",
                    title="Include problem",
                    message=f"Configuration path does not exist: {root}",
                    file=str(root),
                    line=1,
                    hint="Pass an existing configuration file or directory.",
                )
            )
            continue
        combined.merge(analyze(root))
    combined.findings.sort(key=Finding.sort_key)
    return combined
