"""Command-line interface for remmap-rpki-check."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__
from .audit import audit_paths
from .live import LookupError_, TargetRejected, live_validate
from .report import build_report, render
from .rules import Finding, meets_threshold, rules_list

FORMATS = ["text", "json", "sarif"]


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        self.print_usage(sys.stderr)
        sys.stderr.write(self.prog + ": error: " + message + "\n")
        raise SystemExit(1)


def _report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=FORMATS, default="text", help="Output format (default: text).")
    p.add_argument("--output", metavar="FILE", help="Write the report to FILE instead of stdout.")
    p.add_argument("--fail-on", choices=["error", "warning", "none"], default="none",
                   help="Exit with code 2 if any finding is at or above this severity (default: none).")


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog="remmap-rpki-check",
        description="Validate BGP route origins against RPKI ROAs (RFC 6811): live checks of public prefix/origin "
                    "pairs through a public HTTPS validation service, or offline audits of ROA JSON/CSV exports, "
                    "announcement JSON and MRT dumps.",
    )
    parser.add_argument("--version", action="version", version="remmap-rpki-check " + __version__)
    sub = parser.add_subparsers(dest="command", parser_class=Parser)

    c = sub.add_parser("check", help="Validate a public prefix and origin AS live (HTTPS only).")
    c.add_argument("prefix", metavar="prefix", help="Public IP prefix, for example 193.0.0.0/21.")
    c.add_argument("origin", metavar="origin", help="Origin AS, for example 3333 or AS3333.")
    c.add_argument("--resolver", metavar="URL",
                   help="HTTPS RPKI validation service URL (default: RIPEstat rpki-validation).")
    _report_args(c)

    a = sub.add_parser("audit", help="Audit ROA exports and announcements offline, with no network calls.")
    a.add_argument("paths", nargs="+", metavar="file",
                   help="ROA JSON/CSV, announcement JSON, MRT (.mrt, .gz, .bz2) files or directories; '-' for stdin.")
    a.add_argument("--roas", action="append", metavar="FILE",
                   help="ROA export to validate against; the positional files are then read as announcements.")
    _report_args(a)

    sub.add_parser("list-rules", help="List the rule catalog.")
    sub.add_parser("mcp-server", help="Run the stdio JSON-RPC 2.0 MCP server.")
    return parser


def _write(text: str, path: str | None) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


def _findings_from_report(rep: dict) -> list[Finding]:
    return [Finding(f["rule_id"], f.get("path", ""), f["message"], f["severity"]) for f in rep["findings"]]


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 1
    try:
        if args.command == "list-rules":
            for r in rules_list():
                sys.stdout.write(r["id"] + "  " + r["severity"].ljust(8) + " " + r["title"] + "\n")
            return 0
        if args.command == "mcp-server":
            from .mcp_server import serve_stdio
            return serve_stdio()
        if args.command == "audit":
            rep = audit_paths(args.paths, args.roas)
            _write(render(rep, args.format), args.output)
            findings = _findings_from_report(rep)
            if meets_threshold(findings, args.fail_on):
                return 2
            if any(f.rule_id == "RPKI000" for f in findings):
                return 1
            return 0
        if args.command == "check":
            try:
                row, findings = live_validate(args.prefix, args.origin, args.resolver)
            except TargetRejected as exc:
                findings = [Finding("RPKI000", "check", "Rejected: " + str(exc) + ".")]
                rep = build_report("check", [], findings, [], None)
                _write(render(rep, args.format), args.output)
                return 1
            except LookupError_ as exc:
                findings = [Finding("RPKI009", "check", "Live lookup failed: " + str(exc) + ".")]
                rep = build_report("check", [], findings, [], None)
                _write(render(rep, args.format), args.output)
                return 1
            source = row.get("source", "")
            rep = build_report("check", [row], findings, [source], None)
            _write(render(rep, args.format), args.output)
            if meets_threshold(findings, args.fail_on):
                return 2
            if any(f.rule_id == "RPKI009" for f in findings):
                return 1
            return 0
        return 1
    except BrokenPipeError:
        return 0
    except OSError as exc:
        sys.stderr.write("remmap-rpki-check: error: " + str(exc.strerror or exc) + "\n")
        return 1
