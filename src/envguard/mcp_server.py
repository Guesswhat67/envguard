"""Zero-dependency stdio MCP server for coding agents (Grok Build, Cursor, Claude, etc.)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, TextIO

from envguard import __version__
from envguard.auditor import run_audit, sync_env_example

PROTOCOL_VERSION = "2024-11-05"

_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "envguard_check",
        "description": (
            "Audit a repository, staged git diff, or git history for leaked secrets "
            "(including xAI/Grok, OpenAI, Anthropic, AWS, GitHub), .env drift, and undocumented env vars."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository path (default: .)", "default": "."},
                "staged": {"type": "boolean", "description": "Scan staged git diff only", "default": False},
                "history": {"type": "integer", "description": "Scan last N git commits (default: 0)", "default": 0},
                "strict": {"type": "boolean", "description": "Treat warnings as blocking issues", "default": False},
            },
        },
    },
    {
        "name": "envguard_matrix",
        "description": "Return environment variable coverage across .env, .env.example, code, Docker, and CI.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository path (default: .)", "default": "."},
            },
        },
    },
    {
        "name": "envguard_sync_example",
        "description": "Safely add missing env keys to .env.example with empty values (never copies secret values).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository path (default: .)", "default": "."},
                "dry_run": {"type": "boolean", "description": "Preview keys without writing", "default": True},
            },
        },
    },
)


def _tool_check(args: dict[str, Any]) -> dict[str, Any]:
    root = Path(str(args.get("path", ".")))
    if not root.exists():
        raise ValueError(f"Path not found: {root}")
    staged = bool(args.get("staged", False))
    history = int(args.get("history", 0))
    strict = bool(args.get("strict", False))

    report = run_audit(root, staged_only=staged, history_commits=history)
    payload = report.to_dict()
    payload["blocking"] = report.has_blocking_issues(fail_on_warning=strict)
    return payload


def _tool_matrix(args: dict[str, Any]) -> dict[str, Any]:
    root = Path(str(args.get("path", ".")))
    if not root.exists():
        raise ValueError(f"Path not found: {root}")
    report = run_audit(root)
    return {"rows": [row.to_dict() for row in report.matrix]}


def _tool_sync_example(args: dict[str, Any]) -> dict[str, Any]:
    root = Path(str(args.get("path", ".")))
    if not root.exists():
        raise ValueError(f"Path not found: {root}")
    dry_run = bool(args.get("dry_run", True))
    example_path, added = sync_env_example(root, dry_run=dry_run)
    return {
        "file": example_path.name,
        "dry_run": dry_run,
        "added_keys": added,
    }


_TOOL_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "envguard_check": _tool_check,
    "envguard_matrix": _tool_matrix,
    "envguard_sync_example": _tool_sync_example,
}


def _ok_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message; return None for notifications."""
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "ping":
        return _ok_response(req_id, {})
    if method == "initialize":
        return _ok_response(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "envguard", "version": __version__},
            },
        )
    if method == "tools/list":
        return _ok_response(req_id, {"tools": list(_TOOLS)})
    if method == "tools/call":
        name = params.get("name", "")
        handler = _TOOL_HANDLERS.get(name)
        if handler is None:
            return _err_response(req_id, -32601, f"Unknown tool: {name}")
        try:
            data = handler(params.get("arguments") or {})
            return _ok_response(
                req_id,
                {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]},
            )
        except Exception as exc:
            return _ok_response(
                req_id,
                {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True},
            )
    return _err_response(req_id, -32601, f"Method not found: {method}")


def serve_mcp(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    """Run the newline-delimited JSON-RPC stdio MCP server loop."""
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _err_response(None, -32700, f"Parse error: {exc}")
        else:
            resp = handle_message(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
