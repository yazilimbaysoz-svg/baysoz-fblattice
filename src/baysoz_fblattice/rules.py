"""Deterministic rule implementations for the Fluent Bit configuration oracle.

The rules are grouped as conformance, routing and security checks. Every rule
is pure and deterministic: it only consumes a parsed :class:`Config` and emits
:class:`Finding` objects, never touching the filesystem beyond what the parser
already read.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import math
import re

from .model import Config, Entry, Finding, Section, Severity
from .registry import (
    BOOLEAN_FALSE,
    BOOLEAN_TRUE,
    DEPRECATED_PLUGINS,
    RULE_CATALOG,
    SENSITIVE_KEYS,
    Param,
    lookup_plugin,
)

__all__ = [
    "ALL_CHECKS",
    "routing_checks",
    "section_checks",
    "security_checks",
    "service_checks",
]

_LOG_LEVELS = frozenset({"off", "error", "warn", "warning", "info", "debug", "trace"})
_PIPELINE_KINDS = frozenset({"INPUT", "FILTER", "OUTPUT"})
_ALL_INTERFACES = frozenset({"0.0.0.0", "::", "*"})  # noqa: S104
_SIZE_RE = re.compile(
    r"^(?:off|none|0|\d+(?:\.\d+)?\s*(?:b|k|kb|kib|m|mb|mib|g|gb|gib|t|tb|tib)?)$",
    re.IGNORECASE,
)
_TRUE = BOOLEAN_TRUE
_FALSE = BOOLEAN_FALSE


def _finding(
    rule_id: str,
    file: str,
    line: int,
    message: str,
    hint: str = "",
    severity: Severity | None = None,
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity or meta.severity,
        category=meta.category,
        title=meta.title,
        message=message,
        file=file,
        line=line,
        hint=hint,
    )


def _flags(value: str) -> str:
    return value.strip().lower()


def service_checks(config: Config) -> list[Finding]:
    """Validate the [SERVICE] section and global defaults."""
    findings: list[Finding] = []
    services = config.by_kind("SERVICE")
    default_file = config.files[0] if config.files else "<config>"

    if not services:
        findings.append(
            _finding(
                "FB-CONF-001",
                default_file,
                1,
                "No [SERVICE] section was found in the configuration.",
                "Add a [SERVICE] section declaring at least Flush and Log_Level.",
            )
        )

    for extra in services[1:]:
        findings.append(
            _finding(
                "FB-CONF-019",
                extra.file,
                extra.line,
                "An additional [SERVICE] section is defined.",
                "Keep a single [SERVICE] section per logical configuration.",
            )
        )

    for section in services:
        flush_entry = section.entry("flush")
        if flush_entry is not None:
            raw = flush_entry.value.strip()
            if not raw.isdigit() or int(raw) < 1:
                findings.append(
                    _finding(
                        "FB-CONF-002",
                        section.file,
                        flush_entry.line,
                        f"Flush value '{raw}' is not a positive integer number of seconds.",
                        "Use a positive integer such as Flush 5.",
                    )
                )
        level_entry = section.entry("log_level")
        if level_entry is not None:
            raw = level_entry.value.strip().lower()
            if raw not in _LOG_LEVELS:
                findings.append(
                    _finding(
                        "FB-CONF-003",
                        section.file,
                        level_entry.line,
                        f"Log_Level '{level_entry.value.strip()}' is not recognised.",
                        "Use off, error, warn, info, debug or trace.",
                    )
                )
    return findings


def _check_numeric(entry: Entry, spec: Param, file: str) -> Finding | None:
    raw = entry.value.strip()
    try:
        value = float(raw)
    except ValueError:
        return _finding(
            "FB-CONF-009",
            file,
            entry.line,
            f"Parameter '{entry.raw_key}' value '{raw}' is not numeric.",
            "Provide a numeric value.",
        )
    if not math.isfinite(value):
        return _finding(
            "FB-CONF-009",
            file,
            entry.line,
            f"Parameter '{entry.raw_key}' value '{raw}' is not a finite number.",
            "Provide a finite numeric value.",
        )
    if spec.minimum is not None and value < spec.minimum:
        return _finding(
            "FB-CONF-009",
            file,
            entry.line,
            f"Parameter '{entry.raw_key}' value {raw} is below the minimum {spec.minimum:g}.",
            "Raise the value to the documented minimum.",
        )
    if spec.maximum is not None and value > spec.maximum:
        return _finding(
            "FB-CONF-009",
            file,
            entry.line,
            f"Parameter '{entry.raw_key}' value {raw} is above the maximum {spec.maximum:g}.",
            "Lower the value to the documented maximum.",
        )
    return None


def _check_boolean(entry: Entry, file: str) -> Finding | None:
    raw = _flags(entry.value)
    if raw not in _TRUE and raw not in _FALSE:
        return _finding(
            "FB-CONF-010",
            file,
            entry.line,
            f"Parameter '{entry.raw_key}' value '{entry.value.strip()}' is not a boolean.",
            "Use On/Off, true/false, yes/no or 1/0.",
        )
    return None


def _check_enum(entry: Entry, spec: Param, file: str) -> Finding | None:
    raw = _flags(entry.value)
    choices = {choice.lower() for choice in spec.choices}
    if raw not in choices:
        rendered = ", ".join(sorted(spec.choices))
        return _finding(
            "FB-CONF-011",
            file,
            entry.line,
            f"Parameter '{entry.raw_key}' value '{entry.value.strip()}' is not one of: {rendered}.",
            "Use one of the documented values.",
        )
    return None


def _check_size(entry: Entry, file: str) -> Finding | None:
    raw = entry.value.strip()
    if not _SIZE_RE.match(raw):
        return _finding(
            "FB-CONF-018",
            file,
            entry.line,
            f"Parameter '{entry.raw_key}' value '{raw}' is not a valid size.",
            "Use a byte count or a value such as 5MB or 64KiB.",
        )
    return None


def _check_entry(entry: Entry, spec: Param, file: str) -> Finding | None:
    if spec.kind == "numeric":
        return _check_numeric(entry, spec, file)
    if spec.kind == "boolean":
        return _check_boolean(entry, file)
    if spec.kind == "enum":
        return _check_enum(entry, spec, file)
    if spec.kind == "size":
        return _check_size(entry, file)
    return None


def section_checks(config: Config) -> list[Finding]:
    """Validate plugin names, required parameters and parameter types."""
    findings: list[Finding] = []

    for section in config.sections:
        if section.kind.upper() not in _PIPELINE_KINDS:
            continue

        name_entry = section.entry("name")
        plugin = section.plugin()
        if name_entry is None or not plugin:
            findings.append(
                _finding(
                    "FB-CONF-006",
                    section.file,
                    section.line,
                    f"[{section.kind}] section has no plugin Name.",
                    "Add a Name directive naming the plugin to use.",
                )
            )
            continue

        canonical = DEPRECATED_PLUGINS.get(plugin)
        if canonical is not None and canonical != plugin:
            findings.append(
                _finding(
                    "FB-CONF-014",
                    section.file,
                    name_entry.line,
                    f"Plugin '{plugin}' is a deprecated alias for '{canonical}'.",
                    f"Rename Name to {canonical}.",
                )
            )
            plugin = canonical

        schema = lookup_plugin(section.kind, plugin)
        if schema is None:
            findings.append(
                _finding(
                    "FB-CONF-007",
                    section.file,
                    name_entry.line,
                    f"Plugin '{plugin}' is not in the [{section.kind}] reference catalog.",
                    "Confirm the plugin name or update the catalog.",
                )
            )
            continue

        for param_name, spec in schema.items():
            entry = section.entry(param_name)
            if entry is None:
                if spec.required:
                    findings.append(
                        _finding(
                            "FB-CONF-008",
                            section.file,
                            section.line,
                            f"[{section.kind}] plugin '{plugin}' is missing required "
                            f"parameter '{param_name}'.",
                            f"Add {param_name} to the section.",
                        )
                    )
                continue
            if spec.required and not entry.value.strip():
                findings.append(
                    _finding(
                        "FB-CONF-008",
                        section.file,
                        entry.line,
                        f"[{section.kind}] plugin '{plugin}' has empty required "
                        f"parameter '{entry.raw_key}'.",
                        f"Provide a value for {param_name}.",
                    )
                )
                continue
            problem = _check_entry(entry, spec, section.file)
            if problem is not None:
                findings.append(problem)

        if section.kind.upper() == "FILTER" and plugin == "multiline":
            if not (section.has("parser") or section.has("multiline_key")):
                findings.append(
                    _finding(
                        "FB-CONF-008",
                        section.file,
                        section.line,
                        "multiline filter requires either Parser or Multiline_Key.",
                        "Add Parser or Multiline_Key to the multiline filter.",
                    )
                )

    for section in config.sections:
        for duplicate in section.duplicate_keys():
            findings.append(
                _finding(
                    "FB-CONF-015",
                    section.file,
                    duplicate.line,
                    f"Key '{duplicate.raw_key}' is declared more than once in "
                    f"[{section.kind}]; only the last value is used.",
                    "Remove the duplicate key to avoid silent overrides.",
                )
            )
    return findings


def _glob_match(pattern: str, tag: str) -> bool:
    compiled = "^" + "".join(
        ".*" if char == "*" else re.escape(char) for char in pattern
    ) + "$"
    return re.fullmatch(compiled, tag) is not None


def _section_matches(section: Section, tag: str) -> bool:
    patterns = section.get("match")
    if patterns:
        for pattern in patterns.split():
            if _glob_match(pattern, tag):
                return True
    regex = section.get("match_regex")
    if regex:
        try:
            if re.fullmatch(regex, tag):
                return True
        except re.error:
            return False
    return False


def routing_checks(config: Config) -> list[Finding]:
    """Reachability analysis across inputs, filters and outputs by tag."""
    findings: list[Finding] = []
    inputs = config.by_kind("INPUT")
    filters = config.by_kind("FILTER")
    outputs = config.by_kind("OUTPUT")
    default_file = config.files[0] if config.files else "<config>"

    if not inputs:
        findings.append(
            _finding(
                "FB-ROUTE-007",
                default_file,
                1,
                "The pipeline declares no [INPUT] section.",
                "Add at least one input so the pipeline can produce records.",
            )
        )

    tagged: list[tuple[Section, str]] = []
    for section in inputs:
        tag = section.get("tag")
        if tag is None or not tag.strip():
            findings.append(
                _finding(
                    "FB-ROUTE-005",
                    section.file,
                    section.line,
                    f"[INPUT] plugin '{section.plugin() or '?'}' has no Tag.",
                    "Add a Tag so records can be routed to filters and outputs.",
                )
            )
            continue
        tagged.append((section, tag.strip()))

    rewrite_present = any(section.plugin() == "rewrite_tag" for section in filters)
    invalid_regex: set[int] = set()

    for section in [*filters, *outputs]:
        regex_entry = section.entry("match_regex")
        if regex_entry is not None:
            try:
                re.compile(regex_entry.value)
            except re.error as exc:
                invalid_regex.add(id(section))
                findings.append(
                    _finding(
                        "FB-ROUTE-004",
                        section.file,
                        regex_entry.line,
                        f"Match_Regex '{regex_entry.value}' is invalid: {exc}.",
                        "Correct the regular expression.",
                    )
                )
        if section.has("match") and section.has("match_regex"):
            conflict_line = section.entry("match_regex")
            findings.append(
                _finding(
                    "FB-CONF-013",
                    section.file,
                    conflict_line.line if conflict_line else section.line,
                    f"[{section.kind}] declares both Match and Match_Regex.",
                    "Use exactly one of Match or Match_Regex.",
                )
            )
        if not section.has("match") and not section.has("match_regex"):
            findings.append(
                _finding(
                    "FB-CONF-012",
                    section.file,
                    section.line,
                    f"[{section.kind}] plugin '{section.plugin() or '?'}' has no "
                    "Match or Match_Regex, so it receives no records.",
                    "Add Match (for example Match *) or Match_Regex.",
                )
            )

    for output in outputs:
        if not (output.has("match") or output.has("match_regex")):
            continue
        if id(output) in invalid_regex:
            continue
        if not tagged:
            continue
        if not any(_section_matches(output, tag) for _, tag in tagged):
            findings.append(
                _finding(
                    "FB-ROUTE-001",
                    output.file,
                    output.line,
                    f"[OUTPUT] plugin '{output.plugin() or '?'}' matches none of the "
                    "declared input tags and will never receive records.",
                    "Align the output Match with an input Tag.",
                )
            )

    routing_unknown = any(id(output) in invalid_regex for output in outputs)

    for section, tag in tagged:
        if not outputs:
            findings.append(
                _finding(
                    "FB-ROUTE-002",
                    section.file,
                    section.line,
                    f"Input tag '{tag}' has no output to route to; records are dropped.",
                    "Add an output that matches this tag.",
                )
            )
            continue
        if routing_unknown:
            continue
        if not any(_section_matches(output, tag) for output in outputs):
            severity = Severity.INFO if rewrite_present else Severity.ERROR
            suffix = " (rewrite_tag detected; tag may change at runtime)" if rewrite_present else ""
            findings.append(
                _finding(
                    "FB-ROUTE-002",
                    section.file,
                    section.line,
                    f"Input tag '{tag}' is matched by no output; records are dropped{suffix}.",
                    "Add or widen an output Match to cover this tag.",
                    severity=severity,
                )
            )

    for section in filters:
        if not tagged:
            continue
        if id(section) in invalid_regex:
            continue
        if not any(_section_matches(section, tag) for _, tag in tagged):
            findings.append(
                _finding(
                    "FB-ROUTE-003",
                    section.file,
                    section.line,
                    f"[FILTER] plugin '{section.plugin() or '?'}' matches no input tag "
                    "and never executes.",
                    "Align the filter Match with an input Tag.",
                )
            )

    seen_targets: dict[tuple[str, ...], Section] = {}
    for output in outputs:
        target = (
            output.plugin(),
            (output.get("match") or "").strip(),
            (output.get("match_regex") or "").strip(),
            (output.get("host") or "").strip(),
            (output.get("port") or "").strip(),
            (output.get("path") or "").strip(),
            (output.get("uri") or "").strip(),
        )
        if target in seen_targets:
            findings.append(
                _finding(
                    "FB-ROUTE-006",
                    output.file,
                    output.line,
                    f"[OUTPUT] plugin '{output.plugin() or '?'}' duplicates an earlier "
                    "output target; records will be delivered twice.",
                    "Remove or differentiate the duplicate output.",
                )
            )
        else:
            seen_targets[target] = output

    return findings


def security_checks(config: Config) -> list[Finding]:
    """Detect literal secrets, disabled TLS verification and unsafe exposure."""
    findings: list[Finding] = []
    outputs = config.by_kind("OUTPUT")
    inputs = config.by_kind("INPUT")

    for section in config.sections:
        for entry in section.entries:
            key = entry.key.lower()
            value = entry.value.strip()
            if key in SENSITIVE_KEYS and value:
                looks_indirect = "${" in value or value.startswith("$")
                booleanish = value.lower() in _TRUE or value.lower() in _FALSE
                if not looks_indirect and not booleanish:
                    findings.append(
                        _finding(
                            "FB-SEC-001",
                            section.file,
                            entry.line,
                            f"Sensitive parameter '{entry.raw_key}' holds a literal "
                            "credential value.",
                            "Supply this value through an environment variable reference "
                            "such as ${FB_SECRET}.",
                        )
                    )
            if key == "insecure_skip_verify" and value.lower() in _TRUE:
                findings.append(
                    _finding(
                        "FB-SEC-002",
                        section.file,
                        entry.line,
                        "insecure_skip_verify is enabled; TLS certificates are not verified.",
                        "Disable insecure_skip_verify and provide a trusted CA bundle.",
                    )
                )
            if key in {"tls.verify", "tls_verify", "verify"} and value.lower() in _FALSE:
                findings.append(
                    _finding(
                        "FB-SEC-002",
                        section.file,
                        entry.line,
                        f"'{entry.raw_key}' disables TLS certificate verification.",
                        "Set TLS verification on and supply a trusted CA bundle.",
                    )
                )

    for output in outputs:
        if output.plugin() != "forward":
            continue
        tls = output.get("tls")
        if tls is None or tls.strip().lower() in _FALSE:
            findings.append(
                _finding(
                    "FB-SEC-003",
                    output.file,
                    output.line,
                    "The forward output ships records without TLS.",
                    "Enable tls On and configure tls.verify / CA for the forward protocol.",
                )
            )

    for section in inputs:
        plugin = section.plugin()
        if plugin not in {"forward", "http", "tcp", "syslog"}:
            continue
        listen = (section.get("listen") or "").strip()
        if listen not in _ALL_INTERFACES:
            continue
        tls_on = (section.get("tls") or "").strip().lower() in _TRUE
        auth = any(
            section.has(key) for key in ("shared_key", "http_user", "http_passwd", "http_pass")
        )
        if not tls_on and not auth:
            findings.append(
                _finding(
                    "FB-SEC-004",
                    section.file,
                    section.line,
                    f"[INPUT] plugin '{plugin}' listens on all interfaces with neither "
                    "TLS nor authentication.",
                    "Bind to a specific interface or enable TLS and authentication.",
                )
            )

    return findings


def ALL_CHECKS(config: Config) -> list[Finding]:
    """Run every rule family and return a deterministically sorted result."""
    findings: list[Finding] = []
    findings.extend(config.parse_findings)
    findings.extend(service_checks(config))
    findings.extend(section_checks(config))
    findings.extend(routing_checks(config))
    findings.extend(security_checks(config))
    findings.sort(key=Finding.sort_key)
    return findings
