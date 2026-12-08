"""Command-line interface for envguard."""

from __future__ import annotations

import argparse
import json
import stat
from pathlib import Path
from typing import Sequence

from envguard import __version__
from envguard.auditor import run_audit, sync_env_example
from envguard.formatter import (
    format_github,
    format_html,
    format_json,
    format_matrix,
    format_sarif,
    format_text,
)
from envguard.grok_explain import DEFAULT_GROK_MODEL, explain_findings
from envguard.mcp_server import serve_mcp
from envguard.mcp_setup import setup_mcp_configs

_HOOK_SNIPPET = """#!/usr/bin/env sh
# Installed by envguard
if command -v envguard >/dev/null 2>&1; then
  envguard check --staged
else
  python3 -m envguard check --staged
fi
"""

_DEFAULT_IGNORE = """# Paths skipped by envguard
*.min.js
fixtures/
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Catch secret leaks, .env drift, history exposures, and undocumented env vars.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", help="Audit repository, staged diff, or git history")
    check_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    check_p.add_argument("--staged", action="store_true", help="Scan staged git diff only")
    check_p.add_argument(
        "--history",
        nargs="?",
        const=50,
        type=int,
        default=0,
        metavar="N",
        help="Also scan the last N git commits for leaked secrets (default 50 when flag is passed)",
    )
    check_p.add_argument(
        "--format",
        choices=("text", "json", "github", "sarif", "html"),
        default="text",
        help="Output format (default: text)",
    )
    check_p.add_argument("--out", help="Write report output to a file instead of stdout")
    check_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on warnings as well as errors",
    )

    matrix_p = sub.add_parser("matrix", help="Display env variable coverage across .env, code, and infra")
    matrix_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    matrix_p.add_argument("--format", choices=("text", "json"), default="text")

    sync_p = sub.add_parser("sync-example", help="Add missing env keys to .env.example safely")
    sync_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    sync_p.add_argument("--dry-run", action="store_true", help="Preview keys without writing")

    init_p = sub.add_parser("init", help="Initialize .envguardignore and .env.example if missing")
    init_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")

    hook_p = sub.add_parser("install-hook", help="Install git pre-commit hook for staged checks")
    hook_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    hook_p.add_argument("--force", action="store_true", help="Overwrite an existing pre-commit hook")

    sub.add_parser("mcp", help="Run zero-dependency stdio MCP server for coding agents (Grok Build, Cursor, Claude)")

    explain_p = sub.add_parser("explain", help="Audit and ask Grok (xAI) for redacted remediation steps")
    explain_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    explain_p.add_argument("--staged", action="store_true", help="Scan staged git diff only")
    explain_p.add_argument("--history", nargs="?", const=50, type=int, default=0, metavar="N")
    explain_p.add_argument("--model", default=DEFAULT_GROK_MODEL, help=f"xAI model (default: {DEFAULT_GROK_MODEL})")

    setup_p = sub.add_parser("setup-mcp", help="Install envguard MCP config for Grok Build, Cursor, or Claude")
    setup_p.add_argument("--client", choices=("grok", "cursor", "claude", "all"), default="grok")
    setup_p.add_argument("--uvx", action="store_true", help="Use 'uvx envguard mcp' instead of 'envguard mcp'")
    setup_p.add_argument("--dry-run", action="store_true", help="Preview config paths without writing")

    return parser


def _render_check_output(report, fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "github":
        return format_github(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "html":
        return format_html(report)
    return format_text(report)


def _cmd_check(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"envguard: path not found: {root}")
        return 2

    try:
        report = run_audit(root, staged_only=args.staged, history_commits=args.history)
    except RuntimeError as exc:
        print(f"envguard: {exc}")
        return 2

    rendered = _render_check_output(report, args.format)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + ("\n" if rendered and not rendered.endswith("\n") else ""), encoding="utf-8")
        print(f"Wrote {args.format} report to {out_path}")
    elif rendered:
        print(rendered)

    return 1 if report.has_blocking_issues(fail_on_warning=args.strict) else 0


def _cmd_matrix(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"envguard: path not found: {root}")
        return 2
    report = run_audit(root)
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in report.matrix], indent=2))
    else:
        print(format_matrix(report))
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    root = Path(args.path)
    example_path, added = sync_env_example(root, dry_run=args.dry_run)
    if not added:
        print(f"{example_path.name} is already in sync.")
        return 0
    verb = "Would add" if args.dry_run else "Added"
    print(f"{verb} {len(added)} key(s) to {example_path.name}: {', '.join(added)}")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    created: list[str] = []
    ignore_path = root / ".envguardignore"
    if not ignore_path.exists():
        ignore_path.write_text(_DEFAULT_IGNORE, encoding="utf-8")
        created.append(".envguardignore")
    example_path = root / ".env.example"
    if not example_path.exists():
        _, added = sync_env_example(root)
        if not added:
            example_path.write_text("# Environment variables required by this project\n", encoding="utf-8")
        created.append(".env.example")
    if created:
        print(f"Initialized: {', '.join(created)}")
    else:
        print("envguard config files already exist.")
    return 0


def _cmd_install_hook(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    git_dir = root / ".git"
    if not git_dir.is_dir():
        print(f"envguard: not a git repository: {root}")
        return 2

    hook_path = git_dir / "hooks" / "pre-commit"
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    if hook_path.exists() and not args.force:
        print(f"envguard: pre-commit hook already exists at {hook_path} (use --force to overwrite)")
        return 1

    hook_path.write_text(_HOOK_SNIPPET, encoding="utf-8")
    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed pre-commit hook at {hook_path}")
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"envguard: path not found: {root}")
        return 2
    try:
        report = run_audit(root, staged_only=args.staged, history_commits=args.history)
        advice = explain_findings(report, model=args.model)
    except RuntimeError as exc:
        print(f"envguard: {exc}")
        return 2
    print(advice)
    return 1 if report.has_blocking_issues(fail_on_warning=False) else 0


def _cmd_setup_mcp(args: argparse.Namespace) -> int:
    try:
        results = setup_mcp_configs(client=args.client, use_uvx=args.uvx, dry_run=args.dry_run)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"envguard: {exc}")
        return 2
    for cfg_path, action in results:
        print(f"{action}: {cfg_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "matrix":
        return _cmd_matrix(args)
    if args.command == "sync-example":
        return _cmd_sync(args)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "install-hook":
        return _cmd_install_hook(args)
    if args.command == "mcp":
        return serve_mcp()
    if args.command == "explain":
        return _cmd_explain(args)
    if args.command == "setup-mcp":
        return _cmd_setup_mcp(args)
    return 2
