"""Model Context Protocol (MCP) stdio server for coding agents."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .autofix import apply_safe_fixes
from .scanner import format_markdown_report, scan_directory

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "scan_repository",
        "description": (
            "Audit a local repository for leaked secrets, AI-generated security bugs, "
            "anti-slop placeholders, and GitHub launch readiness."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the repository directory (defaults to current working directory).",
                },
                "format": {
                    "type": "string",
                    "enum": ["markdown", "json"],
                    "description": "Output format (default: markdown).",
                },
            },
        },
    },
    {
        "name": "apply_safe_fixes",
        "description": (
            "Safely create missing .gitignore, .env.example (keys only, no secret values), "
            "and MIT LICENSE without overwriting existing files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository path."},
                "owner": {"type": "string", "description": "Copyright holder for LICENSE."},
            },
        },
    },
    {
        "name": "get_launch_checklist",
        "description": "Return the GitHub launch readiness score, grade, and pass/fail checklist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository path."},
            },
        },
    },
]


def handle_mcp_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "shipguard", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        target = Path(args.get("path") or ".").resolve()

        try:
            if name == "scan_repository":
                report = scan_directory(target)
                fmt = args.get("format", "markdown")
                text = json.dumps(report.to_dict(), indent=2) if fmt == "json" else format_markdown_report(report)
            elif name == "apply_safe_fixes":
                actions = apply_safe_fixes(target, owner=args.get("owner") or "Project Contributors")
                text = "\n".join(actions) if actions else "No safe fixes needed."
            elif name == "get_launch_checklist":
                report = scan_directory(target)
                payload = {
                    "score": report.score,
                    "grade": report.grade,
                    "readiness_checks": report.readiness_checks,
                    "summary_by_severity": report.summary_by_severity,
                }
                text = json.dumps(payload, indent=2)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": text}], "isError": False},
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True},
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_mcp_stdio() -> None:
    """Run the MCP JSON-RPC 2.0 loop over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_mcp_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
