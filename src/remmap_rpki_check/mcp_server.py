"""Stdio JSON-RPC 2.0 MCP server for remmap-rpki-check."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .audit import audit_texts
from .live import LookupError_, TargetRejected, live_validate
from .rules import Finding
from .report import build_report, to_sarif
from .rules import rules_list

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
_ANNOT = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}
_FORMAT = {"type": "string", "enum": ["json", "sarif"], "description": "Result format (default: json)."}

TOOLS = [
    {
        "name": "check_origin",
        "description": "Validate a public prefix and origin AS live against RPKI using a public HTTPS validation service. "
                       "Private, special-use and local targets are refused.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string", "description": "Public IP prefix, for example 193.0.0.0/21."},
                "origin": {"type": ["string", "integer"], "description": "Origin AS, for example 3333 or AS3333."},
                "resolver": {"type": "string", "description": "Optional HTTPS validation service URL."},
                "format": _FORMAT,
            },
            "required": ["prefix", "origin"],
        },
        "annotations": _ANNOT,
    },
    {
        "name": "audit_routes",
        "description": "Offline RFC 6811 route-origin validation of announcement JSON or CSV text against ROA JSON or CSV "
                       "text. No network calls.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "roas": {"type": "string", "description": "ROA export text (JSON or CSV)."},
                "announcements": {"type": "string", "description": "Announcement text (JSON or CSV). Optional when roas also contains announcements."},
                "format": _FORMAT,
            },
            "required": [],
        },
        "annotations": _ANNOT,
    },
    {
        "name": "list_rules",
        "description": "List the remmap-rpki-check rule catalog.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": _ANNOT,
    },
]


def _result(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(payload: Any, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}], "isError": is_error}


def _fmt(rep: dict, fmt: Any) -> Any:
    return to_sarif(rep) if fmt == "sarif" else rep


def call_tool(name: str, args: dict, fetch=None) -> tuple[Any, bool]:
    fmt = args.get("format", "json")
    if name == "list_rules":
        return {"rules": rules_list()}, False
    if name == "audit_routes":
        roas = args.get("roas")
        anns = args.get("announcements")
        if roas is None and anns is None:
            raise ValueError("provide roas and/or announcements text")
        if roas is not None and not isinstance(roas, str):
            raise ValueError("roas must be a string")
        if anns is not None and not isinstance(anns, str):
            raise ValueError("announcements must be a string")
        rep = audit_texts(roas, anns)
        return _fmt(rep, fmt), any(f["rule_id"] == "RPKI000" for f in rep["findings"])
    if name == "check_origin":
        if "prefix" not in args or "origin" not in args:
            raise KeyError("prefix" if "prefix" not in args else "origin")
        try:
            row, findings = live_validate(str(args["prefix"]), args["origin"], args.get("resolver"), fetch=fetch)
        except TargetRejected as exc:
            rep = build_report("check", [], [Finding(
                "RPKI000", "check", "Rejected: " + str(exc) + ".")], [], None)
            return _fmt(rep, fmt), True
        except LookupError_ as exc:
            rep = build_report("check", [], [Finding("RPKI009", "check", "Live lookup failed: " + str(exc) + ".")], [], None)
            return _fmt(rep, fmt), True
        rep = build_report("check", [row], findings, [row.get("source", "")], None)
        return _fmt(rep, fmt), any(f.rule_id == "RPKI009" for f in findings)
    raise LookupError(name)


def handle_request(msg: Any, fetch=None) -> dict | None:
    if not isinstance(msg, dict):
        return _error(None, -32600, "Invalid request")
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        version = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return _result(req_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "remmap-rpki-check", "version": __version__},
        })
    if isinstance(method, str) and method.startswith("notifications/"):
        return None
    if req_id is None:
        return None
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        if not isinstance(params, dict):
            return _error(req_id, -32602, "params must be an object")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _error(req_id, -32602, "arguments must be an object")
        try:
            payload, is_error = call_tool(str(params.get("name")), args, fetch=fetch)
        except KeyError as exc:
            return _error(req_id, -32602, "Missing required argument: " + str(exc.args[0]))
        except LookupError:
            return _error(req_id, -32602, "Unknown tool: " + str(params.get("name")))
        except (ValueError, TypeError) as exc:
            return _result(req_id, _tool_result({"error": str(exc)}, True))
        return _result(req_id, _tool_result(payload, is_error))
    return _error(req_id, -32601, "Method not found: " + str(method))


def serve_stdio(in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> int:
    stdin = in_stream or sys.stdin
    stdout = out_stream or sys.stdout
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp: dict | None = _error(None, -32700, "Parse error")
        else:
            resp = handle_request(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
