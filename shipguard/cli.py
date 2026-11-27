"""Command-line interface for ShipGuard."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .autofix import apply_safe_fixes
from .mcp_server import run_mcp_stdio
from .models import ScanReport, Severity
from .scanner import format_markdown_report, scan_directory
from .server import start_ui_server

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "green": "\033[32m",
    "red": "\033[31m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "magenta": "\033[35m",
}


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _c(color: str, text: str) -> str:
    if not _supports_color():
        return text
    return f"{ANSI[color]}{text}{ANSI['reset']}"


def _sev_badge(sev: Severity) -> str:
    color = {
        Severity.CRITICAL: "red",
        Severity.HIGH: "magenta",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }[sev]
    return _c(color, f"[{sev.value.upper():8}]")


def print_terminal_report(report: ScanReport) -> None:
    score_color = "green" if report.score >= 85 else "yellow" if report.score >= 65 else "red"
    print()
    print(_c("bold", f"ShipGuard v{__version__}") + f" — {report.target_path}")
    print(
        "Launch Readiness: "
        + _c(score_color, f"{report.score}/100 (Grade {report.grade})")
        + f"  |  {report.files_scanned} files, {report.lines_scanned:,} lines in {report.duration_ms} ms"
    )
    print("-" * 72)

    if report.readiness_checks:
        for chk in report.readiness_checks:
            mark = _c("green", "PASS") if chk["passed"] else _c("red", "FAIL")
            print(f"  {mark}  {chk['name']:<20} {chk['detail']}")
        print("-" * 72)

    if not report.findings:
        print(_c("green", "No findings detected! Your repository is ready to ship."))
        print()
        return

    for f in report.findings:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"{_sev_badge(f.severity)} {_c('bold', f.rule_id)} {f.title}  ({_c('cyan', loc)})")
        print(f"           {f.message}")
        if f.snippet:
            print(f"           {_c('dim', f.snippet)}")
        print(f"           {_c('green', 'Fix:')} {f.fix_hint}")
    print()


def _should_fail(report: ScanReport, threshold: str | None) -> bool:
    if not threshold:
        return False
    limit = Severity(threshold).rank
    return any(f.severity.rank <= limit for f in report.findings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shipguard",
        description="Pre-launch, secret, security & anti-slop auditor for repositories and AI agents.",
    )
    parser.add_argument("--version", action="version", version=f"shipguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    # scan
    p_scan = sub.add_parser("scan", help="Scan a repository directory")
    p_scan.add_argument("path", nargs="?", default=".", help="Target directory (default: .)")
    p_scan.add_argument("--json", action="store_true", help="Output JSON")
    p_scan.add_argument("--markdown", action="store_true", help="Output Markdown")
    p_scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit non-zero if any finding meets or exceeds severity",
    )

    # fix
    p_fix = sub.add_parser("fix", help="Safely generate missing .gitignore, .env.example, and LICENSE")
    p_fix.add_argument("path", nargs="?", default=".", help="Target directory (default: .)")
    p_fix.add_argument("--owner", default="Project Contributors", help="License copyright holder")

    # ui
    p_ui = sub.add_parser("ui", help="Launch interactive local Web UI")
    p_ui.add_argument("path", nargs="?", default=None, help="Optional initial directory to scan")
    p_ui.add_argument("--port", type=int, default=4310, help="HTTP port (default: 4310)")
    p_ui.add_argument("--no-browser", action="store_true", help="Do not auto-open browser tab")

    # mcp
    sub.add_parser("mcp", help="Run as an MCP stdio server for Claude Code, Cursor, Codex, or Antigravity")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "scan"

    if cmd == "mcp":
        run_mcp_stdio()
        return 0

    if cmd == "ui":
        start_ui_server(args.path, port=args.port, open_browser=not args.no_browser)
        return 0

    if cmd == "fix":
        actions = apply_safe_fixes(args.path, owner=args.owner)
        if actions:
            for act in actions:
                print(f"[fixed] {act}")
        else:
            print("No safe fixes needed.")
        report = scan_directory(args.path)
        print_terminal_report(report)
        return 0

    # Default: scan
    target = getattr(args, "path", ".")
    report = scan_directory(target)
    if getattr(args, "json", False):
        print(json.dumps(report.to_dict(), indent=2))
    elif getattr(args, "markdown", False):
        print(format_markdown_report(report))
    else:
        print_terminal_report(report)

    return 1 if _should_fail(report, getattr(args, "fail_on", None)) else 0
