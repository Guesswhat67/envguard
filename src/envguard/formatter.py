"""Output formatters for terminal, JSON, and GitHub Actions annotations."""

from __future__ import annotations

import json
import os
import sys

from envguard.models import AuditReport, Severity


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _paint(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def format_text(report: AuditReport, use_color: bool | None = None) -> str:
    """Format an audit report as readable terminal output."""
    color = _supports_color() if use_color is None else use_color
    lines: list[str] = []

    header = f"envguard audit: {report.files_scanned} files scanned, {report.code_refs_found} env vars referenced"
    lines.append(_paint(header, "1", color))

    if not report.findings:
        lines.append(_paint("PASS  No secret leaks or .env drift issues found.", "32", color))
        return "\n".join(lines)

    severity_style = {
        Severity.ERROR: ("ERROR", "31"),
        Severity.WARNING: ("WARN ", "33"),
        Severity.INFO: ("INFO ", "36"),
    }

    for item in report.findings:
        label, ansi = severity_style[item.severity]
        loc = f"{item.file}:{item.line}" if item.line else item.file
        badge = _paint(label, ansi, color)
        lines.append(f"  {badge} [{item.rule}] {loc} — {item.message}")
        if item.preview:
            lines.append(f"         match: {item.preview}")
        if item.hint:
            lines.append(f"         hint:  {item.hint}")

    summary = (
        f"Summary: {report.error_count} error(s), "
        f"{report.warning_count} warning(s), "
        f"{report.info_count} info"
    )
    summary_code = "31" if report.error_count else ("33" if report.warning_count else "32")
    lines.append(_paint(summary, summary_code, color))
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    """Serialize an audit report to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_github(report: AuditReport) -> str:
    """Format findings as GitHub Actions workflow annotations."""
    lines: list[str] = []
    level_map = {
        Severity.ERROR: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "notice",
    }
    for item in report.findings:
        level = level_map[item.severity]
        meta = f"file={item.file}"
        if item.line:
            meta += f",line={item.line}"
        lines.append(f"::{level} {meta}::[{item.rule}] {item.message}")
    return "\n".join(lines)
