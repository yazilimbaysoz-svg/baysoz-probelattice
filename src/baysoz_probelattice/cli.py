"""Command line interface for Baysoz Probelattice.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import ATTRIBUTION, HOMEPAGE, __version__
from .errors import ProbelatticeError, UsageError
from .extract import build_inventory
from .loader import Document, collect_files, display_path, parse_documents, read_file
from .model import severity_from_name
from .report import render
from .rules import RULES, evaluate

_FAIL_CHOICES = ("none", "low", "medium", "high")


def _color_enabled(no_color: bool, output: str | None, fmt: str) -> bool:
    if no_color or output is not None or fmt != "text":
        return False
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def _parse_ignored(values: list[str]) -> frozenset[str]:
    ignored: set[str] = set()
    for value in values:
        for token in value.split(","):
            rule_id = token.strip().upper()
            if not rule_id:
                continue
            if rule_id not in RULES:
                raise UsageError(f"unknown rule id: {rule_id}")
            ignored.add(rule_id)
    return frozenset(ignored)


def _load_documents(targets: list[str]) -> tuple[list[Document], int]:
    documents: list[Document] = []
    files = 0
    if targets == ["-"]:
        text = sys.stdin.read()
        documents.extend(parse_documents(text, "<stdin>"))
        return documents, 1
    if "-" in targets:
        raise UsageError("stdin ('-') cannot be combined with file targets")
    paths = collect_files(targets, Path.cwd())
    if not paths:
        raise UsageError("no .yaml or .yml files found in the given targets")
    for path in paths:
        text = read_file(path)
        documents.extend(parse_documents(text, display_path(path, Path.cwd())))
        files += 1
    return documents, files


def _list_rules() -> str:
    lines = [
        f"probelattice {__version__} - rule catalog",
        f"{ATTRIBUTION}",
        "",
    ]
    for rule_id in sorted(RULES):
        meta = RULES[rule_id]
        lines.append(f"{rule_id}  {meta.severity.value:<6}  {meta.name}")
        lines.append(f"       {meta.title}")
        lines.append(f"       tags: {', '.join(meta.tags)}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="probelattice",
        description=(
            "Offline Kubernetes probe lifecycle safety oracle. Detects restart loops, "
            "cascading readiness failures and terminating-pod traffic races from manifests. "
            f"By {ATTRIBUTION}."
        ),
        epilog=(
            "Rule IDs are stable and documented in docs/ARCHITECTURE.md. "
            f"Homepage: {HOMEPAGE} - {ATTRIBUTION}"
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        metavar="PATH",
        help="YAML file(s) or directories to scan; use '-' to read a manifest from stdin",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        default=None,
        help="write the report to FILE instead of stdout",
    )
    parser.add_argument(
        "--fail-on",
        choices=_FAIL_CHOICES,
        default="high",
        help="exit non-zero when a finding at or above this severity exists (default: high)",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULES",
        help="comma-separated rule IDs to suppress; may be repeated",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colour in text output",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print the rule catalog and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"probelattice {__version__} - {ATTRIBUTION}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        print(_list_rules())
        return 0
    if not args.targets:
        parser.error("at least one PATH is required (or use --list-rules)")
    try:
        ignored = _parse_ignored(args.ignore)
        documents, files = _load_documents(args.targets)
        inventory = build_inventory(documents, files)
        findings = evaluate(inventory, documents, ignored=ignored)
        color = _color_enabled(args.no_color, args.output, args.format)
        report = render(findings, inventory, args.format, color=color)
    except ProbelatticeError as exc:
        print(f"probelattice: error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"probelattice: error: {exc}", file=sys.stderr)
        return 2

    if args.output:
        try:
            Path(args.output).write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"probelattice: error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        print(report)

    if args.fail_on == "none":
        return 0
    threshold = severity_from_name(args.fail_on)
    if any(finding.severity.rank >= threshold.rank for finding in findings):
        return 1
    return 0


__all__ = ["main"]

if __name__ == "__main__":
    raise SystemExit(main())
