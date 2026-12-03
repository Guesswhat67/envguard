"""Command-line interface for envguard."""

from __future__ import annotations

import argparse
import stat
from pathlib import Path
from typing import Sequence

from envguard import __version__
from envguard.auditor import run_audit, sync_env_example
from envguard.formatter import format_github, format_json, format_text

_HOOK_SNIPPET = """#!/usr/bin/env sh
# Installed by envguard
if command -v envguard >/dev/null 2>&1; then
  envguard check --staged
else
  python3 -m envguard check --staged
fi
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Catch secret leaks, .env drift, and undocumented env vars before commit.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", help="Audit repository or staged git diff")
    check_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    check_p.add_argument("--staged", action="store_true", help="Scan staged git diff only")
    check_p.add_argument(
        "--format",
        choices=("text", "json", "github"),
        default="text",
        help="Output format (default: text)",
    )
    check_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on warnings as well as errors",
    )

    sync_p = sub.add_parser("sync-example", help="Add missing env keys to .env.example safely")
    sync_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    sync_p.add_argument("--dry-run", action="store_true", help="Preview keys without writing")

    hook_p = sub.add_parser("install-hook", help="Install git pre-commit hook for staged checks")
    hook_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
    hook_p.add_argument("--force", action="store_true", help="Overwrite an existing pre-commit hook")

    return parser


def _cmd_check(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"envguard: path not found: {root}")
        return 2

    try:
        report = run_audit(root, staged_only=args.staged)
    except RuntimeError as exc:
        print(f"envguard: {exc}")
        return 2

    if args.format == "json":
        print(format_json(report))
    elif args.format == "github":
        rendered = format_github(report)
        if rendered:
            print(rendered)
    else:
        print(format_text(report))

    return 1 if report.has_blocking_issues(fail_on_warning=args.strict) else 0


def _cmd_sync(args: argparse.Namespace) -> int:
    root = Path(args.path)
    example_path, added = sync_env_example(root, dry_run=args.dry_run)
    if not added:
        print(f"{example_path.name} is already in sync.")
        return 0
    verb = "Would add" if args.dry_run else "Added"
    print(f"{verb} {len(added)} key(s) to {example_path.name}: {', '.join(added)}")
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "sync-example":
        return _cmd_sync(args)
    if args.command == "install-hook":
        return _cmd_install_hook(args)
    return 2
