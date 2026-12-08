"""Parser for the Fluent Bit classic ``key value`` configuration format.

The parser understands ``[SECTION]`` headers, ``@INCLUDE`` directives,
``@SET`` variable definitions, ``${VAR}`` / ``${VAR:-default}`` environment
expansion and comment lines. It never touches the network or a heavy service.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .model import Config, Entry, Finding, Section, Severity

__all__ = ["KNOWN_SECTIONS", "parse_config", "parse_file", "substitute_variables"]

KNOWN_SECTIONS = frozenset(
    {"SERVICE", "INPUT", "FILTER", "OUTPUT", "PARSER", "MULTILINE_PARSER"}
)

_SECTION_RE = re.compile(r"^\[([A-Za-z_][A-Za-z0-9_]*)\]$")
_INCLUDE_RE = re.compile(r"^@INCLUDE\s+(\S.*)$", re.IGNORECASE)
_SET_RE = re.compile(r"^@SET\s+(\S+)\s+(.*)$", re.IGNORECASE)
_KEY_VALUE_RE = re.compile(r"^(\S+)\s+(.*)$")
_VAR_RE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)


def substitute_variables(
    text: str,
    variables: dict[str, str],
    environ: dict[str, str] | None = None,
) -> tuple[str, list[str]]:
    """Expand ``${VAR}`` / ``${VAR:-default}`` / ``$VAR`` references.

    ``@SET`` definitions take precedence over process environment variables.
    A missing variable without a default expands to the empty string and is
    reported back so the caller can raise a conformance finding.
    """
    env = environ if environ is not None else dict(os.environ)
    missing: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            name = match.group(1)
            default = match.group(2)
            if name in variables:
                return variables[name]
            if name in env:
                return env[name]
            if default is not None:
                return default
            missing.append(name)
            return ""
        name = match.group(3)
        if name in variables:
            return variables[name]
        if name in env:
            return env[name]
        missing.append(name)
        return ""

    return _VAR_RE.sub(_replace, text), missing


class _Parser:
    """Stateful recursive-descent parser for one logical configuration."""

    def __init__(self, environ: dict[str, str] | None = None) -> None:
        self.config = Config()
        self.variables: dict[str, str] = {}
        self.environ = environ if environ is not None else dict(os.environ)
        self._seen: set[str] = set()
        self._stack: list[str] = []

    def parse_root(self, path: Path) -> Config:
        self._parse_file(path, included_by=None)
        return self.config

    def _parse_file(self, path: Path, included_by: tuple[str, int] | None) -> None:
        resolved = path.resolve()
        display = str(path)
        if not resolved.is_file():
            if included_by is not None:
                origin_file, origin_line = included_by
                self.config.parse_findings.append(
                    Finding(
                        rule_id="FB-CONF-017",
                        severity=Severity.ERROR,
                        category="conformance",
                        title="Include target not found",
                        message=f"@INCLUDE target does not exist: {display}",
                        file=origin_file,
                        line=origin_line,
                        hint="Fix the @INCLUDE path or add the missing file.",
                    )
                )
            return

        key = str(resolved)
        if key in self._stack:
            origin_file, origin_line = included_by or (display, 1)
            self.config.parse_findings.append(
                Finding(
                    rule_id="FB-CONF-017",
                    severity=Severity.ERROR,
                    category="conformance",
                    title="Include cycle detected",
                    message=f"@INCLUDE cycle detected while reading: {display}",
                    file=origin_file,
                    line=origin_line,
                    hint="Break the @INCLUDE cycle between configuration files.",
                )
            )
            return
        if key in self._seen:
            return

        self._seen.add(key)
        self._stack.append(key)
        if display not in self.config.files:
            self.config.files.append(display)

        try:
            text = resolved.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # pragma: no cover - defensive filesystem guard
            origin_file, origin_line = included_by or (display, 1)
            self.config.parse_findings.append(
                Finding(
                    rule_id="FB-CONF-017",
                    severity=Severity.ERROR,
                    category="conformance",
                    title="Configuration file unreadable",
                    message=f"Could not read {display}: {exc}",
                    file=origin_file,
                    line=origin_line,
                    hint="Check file permissions and encoding.",
                )
            )
            self._stack.pop()
            return

        self._parse_text(text, display, resolved.parent)
        self._stack.pop()

    def _parse_text(self, text: str, display: str, base_dir: Path) -> None:
        current: Section | None = None
        for index, raw in enumerate(text.splitlines(), start=1):
            line = raw.rstrip("\r")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            include = _INCLUDE_RE.match(stripped)
            if include:
                target = self._expand(include.group(1).strip(), display, index)[0]
                candidate = Path(target)
                if not candidate.is_absolute():
                    candidate = base_dir / candidate
                self._parse_file(candidate, included_by=(display, index))
                continue

            setter = _SET_RE.match(stripped)
            if setter:
                name = setter.group(1)
                value = self._expand(setter.group(2).strip(), display, index)[0]
                self.variables[name] = value
                continue

            section = _SECTION_RE.match(stripped)
            if section:
                kind = section.group(1).upper()
                current = Section(kind=kind, line=index, file=display)
                self.config.sections.append(current)
                if kind not in KNOWN_SECTIONS:
                    self.config.parse_findings.append(
                        Finding(
                            rule_id="FB-CONF-004",
                            severity=Severity.ERROR,
                            category="conformance",
                            title="Unknown or malformed section header",
                            message=f"Unrecognised section header [{kind}].",
                            file=display,
                            line=index,
                            hint="Use SERVICE, INPUT, FILTER, OUTPUT, PARSER or MULTILINE_PARSER.",
                        )
                    )
                continue

            if stripped.startswith("["):
                self.config.parse_findings.append(
                    Finding(
                        rule_id="FB-CONF-004",
                        severity=Severity.ERROR,
                        category="conformance",
                        title="Unknown or malformed section header",
                        message=f"Malformed section header: {stripped}",
                        file=display,
                        line=index,
                        hint="Section headers look like [INPUT] or [OUTPUT].",
                    )
                )
                continue

            pair = _KEY_VALUE_RE.match(stripped)
            if pair is None:
                key, value = stripped, ""
            else:
                key, value = pair.group(1), pair.group(2).strip()
            value = self._expand(value, display, index)[0]

            if current is None:
                self.config.parse_findings.append(
                    Finding(
                        rule_id="FB-CONF-005",
                        severity=Severity.ERROR,
                        category="conformance",
                        title="Key/value outside a section",
                        message=f"Directive '{key}' appears before any [SECTION] header.",
                        file=display,
                        line=index,
                        hint="Place every key/value pair inside a section.",
                    )
                )
                continue

            current.entries.append(
                Entry(key=key.lower(), value=value, line=index, raw_key=key)
            )

    def _expand(
        self, value: str, display: str, index: int
    ) -> tuple[str, list[str]]:
        expanded, missing = substitute_variables(value, self.variables, self.environ)
        for name in dict.fromkeys(missing):
            self.config.parse_findings.append(
                Finding(
                    rule_id="FB-CONF-016",
                    severity=Severity.ERROR,
                    category="conformance",
                    title="Undefined environment variable",
                    message=f"Environment variable '{name}' is referenced but not defined.",
                    file=display,
                    line=index,
                    hint=f"Export {name} or provide a ${{{{{name}:-default}}}} fallback.",
                )
            )
        return expanded, missing


def parse_file(path: str | os.PathLike[str], environ: dict[str, str] | None = None) -> Config:
    """Parse a single root Fluent Bit configuration file and its includes."""
    return _Parser(environ=environ).parse_root(Path(path))


def parse_config(
    text: str,
    filename: str = "<memory>",
    environ: dict[str, str] | None = None,
) -> Config:
    """Parse configuration text held in memory (used for tests and fixtures)."""
    parser = _Parser(environ=environ)
    parser._seen.add(filename)
    if filename not in parser.config.files:
        parser.config.files.append(filename)
    parser._parse_text(text, filename, Path.cwd())
    return parser.config
