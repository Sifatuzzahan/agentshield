"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .discover import known_config_paths
from .models import SEVERITIES, SEVERITY_RANK
from .reporters import FORMATS, render
from .rules import RULES
from .scanner import scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentshield",
        description="Security scanner for AI agent and MCP server configurations.",
        epilog="Example: agentshield scan --auto",
    )
    parser.add_argument("--version", action="version", version="agentshield %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    scan_cmd = sub.add_parser("scan", help="scan files or folders for risky agent / MCP settings")
    scan_cmd.add_argument("paths", nargs="*", help="files or folders to scan (default: current folder)")
    scan_cmd.add_argument("--auto", action="store_true", help="scan well-known MCP client configs in your home folder")
    scan_cmd.add_argument("-f", "--format", choices=FORMATS, default="text", help="report format (default: text)")
    scan_cmd.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of the screen")
    scan_cmd.add_argument(
        "--fail-on",
        choices=SEVERITIES + ("never",),
        default="high",
        help="exit with code 1 when a finding at or above this severity exists (default: high)",
    )
    scan_cmd.add_argument(
        "--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity"
    )
    scan_cmd.add_argument("--ignore", action="append", default=[], metavar="RULE_ID", help="skip a rule (repeatable)")
    scan_cmd.add_argument("--no-color", action="store_true", help="disable colored output")

    sub.add_parser("rules", help="list all detection rules")
    return parser


def _setup_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 - best effort only
            pass


def _cmd_rules() -> int:
    print("%-6s  %-9s  %s" % ("ID", "SEVERITY", "TITLE"))
    for meta in RULES.values():
        print("%-6s  %-9s  %s" % (meta.id, meta.severity, meta.title))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    ignore = {r.upper() for r in args.ignore}
    unknown = sorted(ignore - set(RULES))
    if unknown:
        print("agentshield: unknown rule id(s): %s" % ", ".join(unknown), file=sys.stderr)
        return 2

    paths: List[str] = list(args.paths)
    if args.auto:
        paths.extend(str(p) for p in known_config_paths())
    elif not paths:
        paths = ["."]

    result = scan(paths)
    minimum = SEVERITY_RANK[args.min_severity]
    result.findings = [
        f for f in result.findings if f.rule_id not in ignore and SEVERITY_RANK[f.severity] >= minimum
    ]

    use_color = (
        args.format == "text"
        and not args.output
        and not args.no_color
        and not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
    )
    if use_color and os.name == "nt":
        os.system("")  # enables ANSI escape codes in the Windows console

    report = render(result, args.format, color=use_color)
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(report, encoding="utf-8")
        print("Report written to %s" % target, file=sys.stderr)
    else:
        sys.stdout.write(report)

    if result.errors and not result.files:
        return 2
    if args.fail_on != "never":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    _setup_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return _cmd_rules()
    if args.command == "scan":
        return _cmd_scan(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
