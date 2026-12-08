"""Command line interface for baysoz-fblattice.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import CONTACT, PROJECT_URL, VENDOR, __version__
from .engine import Analysis, analyze_paths, discover_roots
from .registry import RULE_CATALOG
from .report import render_json, render_sarif, render_text

__all__ = ["build_parser", "main"]

_COMMANDS = frozenset({"check", "rules", "version"})
_FAIL_ORDER = {"none": 0, "info": 1, "warning": 2, "error": 3}
_FORMATS = ("text", "json", "sarif")

_DESCRIPTION = (
    "Offline Fluent Bit configuration conformance, tag-routing reachability and\n"
    "secret/TLS security oracle with deterministic text, JSON and SARIF 2.1.0\n"
    f"CI gates.\n\n{VENDOR} <{CONTACT}> — {PROJECT_URL}"
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the full argparse parser tree."""
    parser = argparse.ArgumentParser(
        prog="fblattice",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"Published by {VENDOR} <{CONTACT}>.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"fblattice {__version__} — {VENDOR} <{CONTACT}>",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    check = subparsers.add_parser(
        "check",
        help="Analyse one or more Fluent Bit configuration files or directories.",
        description="Analyse Fluent Bit classic configuration for conformance, "
        "routing reachability and security hazards.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"{VENDOR} <{CONTACT}> — {PROJECT_URL}",
    )
    check.add_argument(
        "paths",
        nargs="+",
        metavar="PATH",
        help="Configuration file(s) or directory(ies) to analyse.",
    )
    check.add_argument(
        "--format",
        choices=_FORMATS,
        default="text",
        help="Report format (default: text).",
    )
    check.add_argument(
        "--fail-on",
        choices=tuple(_FAIL_ORDER),
        default="error",
        help="Lowest severity that makes the command exit non-zero (default: error).",
    )
    check.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Write the report to FILE instead of standard output.",
    )

    rules = subparsers.add_parser(
        "rules",
        help="List every rule with its severity and description.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"{VENDOR} <{CONTACT}> — {PROJECT_URL}",
    )
    rules.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Rules listing format (default: text).",
    )

    version = subparsers.add_parser(
        "version",
        help="Print the version and attribution.",
    )
    version.set_defaults(command="version")

    return parser


def _gate(analysis: Analysis, fail_on: str) -> bool:
    threshold = _FAIL_ORDER[fail_on]
    if threshold == 0:
        return True
    return all(finding.severity.rank < threshold for finding in analysis.findings)


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _run_check(args: argparse.Namespace) -> int:
    roots = discover_roots(args.paths)
    if not roots:
        sys.stderr.write(
            "fblattice: no Fluent Bit configuration files were found in the "
            "given path(s).\n"
        )
        return 2

    analysis = analyze_paths(args.paths)
    if args.format == "json":
        report = render_json(analysis)
    elif args.format == "sarif":
        report = render_sarif(analysis)
    else:
        report = render_text(analysis)

    _emit(report, args.output)

    if args.output and args.format == "text":
        summary = analysis.summary
        sys.stderr.write(
            f"fblattice: {summary.error} error(s), {summary.warning} warning(s), "
            f"{summary.info} info -> {args.output}\n"
        )

    return 0 if _gate(analysis, args.fail_on) else 1


def _run_rules(args: argparse.Namespace) -> int:
    metas = [RULE_CATALOG[rule_id] for rule_id in sorted(RULE_CATALOG)]
    if args.format == "json":
        payload = {
            "tool": "fblattice",
            "version": __version__,
            "vendor": VENDOR,
            "contact": CONTACT,
            "rules": [
                {
                    "ruleId": meta.rule_id,
                    "title": meta.title,
                    "category": meta.category,
                    "severity": meta.severity.value,
                    "description": meta.description,
                    "tags": list(meta.tags),
                }
                for meta in metas
            ],
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0

    lines = [
        f"fblattice {__version__} — rule catalog",
        f"{VENDOR} <{CONTACT}> — {PROJECT_URL}",
        "",
    ]
    for meta in metas:
        lines.append(f"{meta.rule_id}  [{meta.severity.value:7}]  {meta.title}")
        lines.append(f"    {meta.description}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _run_version() -> int:
    sys.stdout.write(f"fblattice {__version__} — {VENDOR} <{CONTACT}>\n")
    return 0


def _normalise_argv(argv: list[str]) -> list[str]:
    if not argv:
        return argv
    first = argv[0]
    if first in {"-h", "--help", "--version"}:
        return argv
    if first not in _COMMANDS:
        return ["check", *argv]
    return argv


def main(argv: list[str] | None = None) -> int:
    """Entry point used by the ``fblattice`` console script."""
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not raw:
        parser.print_help()
        return 0
    args = parser.parse_args(_normalise_argv(raw))

    if args.command == "version" or args.command is None:
        return _run_version()
    if args.command == "rules":
        return _run_rules(args)
    return _run_check(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
