"""Output formatters for terminal, JSON, GitHub Actions, SARIF 2.1.0, HTML, and matrix."""

from __future__ import annotations

import html
import json
import os
import sys

from envguard import __version__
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

    history_note = f", {report.commits_scanned} commits scanned" if report.commits_scanned else ""
    header = (
        f"envguard audit: {report.files_scanned} files scanned"
        f"{history_note}, {report.code_refs_found} env vars referenced"
    )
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


def format_sarif(report: AuditReport) -> str:
    """Format findings as SARIF v2.1.0 for GitHub Code Scanning."""
    level_map = {
        Severity.ERROR: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "note",
    }
    rules_seen: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for item in report.findings:
        if item.rule not in rules_seen:
            rules_seen[item.rule] = {
                "id": item.rule,
                "shortDescription": {"text": item.rule.replace(".", " ")},
            }
        location: dict[str, object] = {
            "physicalLocation": {
                "artifactLocation": {"uri": item.file},
            }
        }
        if item.line:
            location["physicalLocation"]["region"] = {"startLine": item.line}

        message_text = item.message
        if item.hint:
            message_text = f"{item.message} Hint: {item.hint}"

        results.append(
            {
                "ruleId": item.rule,
                "level": level_map[item.severity],
                "message": {"text": message_text},
                "locations": [location],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envguard",
                        "version": __version__,
                        "informationUri": "https://github.com/Guesswhat67/envguard",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_matrix(report: AuditReport) -> str:
    """Format cross-surface environment variable coverage as an aligned table."""
    if not report.matrix:
        return "No environment variables discovered across .env files, code, or infra configs."

    headers = ("VARIABLE", "EXAMPLE", "LOCAL", "CODE", "INFRA", "STATUS")
    rows = [
        (
            r.name,
            "yes" if r.in_example else "-",
            "yes" if r.in_local else "-",
            "yes" if r.in_code else "-",
            "yes" if r.in_infra else "-",
            r.status,
        )
        for r in report.matrix
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]

    def _fmt(cols: tuple[str, ...]) -> str:
        return "  ".join(col.ljust(widths[idx]) for idx, col in enumerate(cols))

    sep = "  ".join("-" * w for w in widths)
    out = [_fmt(headers), sep]
    out.extend(_fmt(row) for row in rows)
    return "\n".join(out)


def format_html(report: AuditReport) -> str:
    """Render a self-contained interactive HTML security and drift dashboard."""
    esc = lambda s: html.escape(str(s), quote=True)

    finding_rows = []
    for item in report.findings:
        sev = item.severity.value
        loc = f"{item.file}:{item.line}" if item.line else item.file
        preview_html = f"<code>{esc(item.preview)}</code>" if item.preview else ""
        hint_html = f"<div class='hint'>{esc(item.hint)}</div>" if item.hint else ""
        finding_rows.append(
            f"<tr data-sev='{esc(sev)}'>"
            f"<td><span class='badge badge-{esc(sev)}'>{esc(sev.upper())}</span></td>"
            f"<td><code>{esc(item.rule)}</code></td>"
            f"<td><code>{esc(loc)}</code></td>"
            f"<td>{esc(item.message)} {preview_html}{hint_html}</td>"
            f"</tr>"
        )

    matrix_rows = []
    for row in report.matrix:
        mark = lambda flag: "<span class='yes'>yes</span>" if flag else "<span class='no'>-</span>"
        matrix_rows.append(
            f"<tr>"
            f"<td><code>{esc(row.name)}</code></td>"
            f"<td>{mark(row.in_example)}</td>"
            f"<td>{mark(row.in_local)}</td>"
            f"<td>{mark(row.in_code)}</td>"
            f"<td>{mark(row.in_infra)}</td>"
            f"<td><span class='status status-{esc(row.status.lower())}'>{esc(row.status)}</span></td>"
            f"</tr>"
        )

    findings_body = (
        "".join(finding_rows)
        if finding_rows
        else "<tr><td colspan='4' class='empty'>No secret leaks or .env drift issues found.</td></tr>"
    )
    matrix_body = (
        "".join(matrix_rows)
        if matrix_rows
        else "<tr><td colspan='6' class='empty'>No environment variables referenced.</td></tr>"
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>envguard Audit Report</title>
<style>
  :root {{ --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --err:#f85149; --warn:#d29922; --info:#58a6ff; --ok:#3fb950; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  h1 {{ margin:0 0 6px; font-size:22px; }}
  .sub {{ color:var(--muted); margin-bottom:20px; font-size:13px; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:22px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; }}
  .card .n {{ font-size:24px; font-weight:700; margin-top:4px; }}
  .toolbar {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; align-items:center; }}
  button {{ background:var(--card); color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:6px 12px; cursor:pointer; font-size:13px; }}
  button.active {{ border-color:var(--info); color:var(--info); }}
  input {{ background:var(--card); color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:13px; min-width:220px; margin-left:auto; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; margin-bottom:26px; font-size:13px; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; background:#12171e; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
  .badge {{ padding:2px 7px; border-radius:999px; font-size:11px; font-weight:700; }}
  .badge-error {{ background:rgba(248,81,73,.16); color:var(--err); }}
  .badge-warning {{ background:rgba(210,153,34,.16); color:var(--warn); }}
  .badge-info {{ background:rgba(88,166,255,.16); color:var(--info); }}
  .hint {{ color:var(--muted); font-size:12px; margin-top:4px; }}
  .yes {{ color:var(--ok); font-weight:600; }}
  .no {{ color:var(--muted); }}
  .status-ok {{ color:var(--ok); }}
  .status-undocumented, .status-missing_local {{ color:var(--warn); font-weight:600; }}
  .status-unused {{ color:var(--info); }}
  .empty {{ text-align:center; color:var(--muted); padding:20px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>envguard Audit Report</h1>
  <div class="sub">Root: <code>{esc(report.root)}</code> &middot; Files scanned: {report.files_scanned} &middot; Commits scanned: {report.commits_scanned} &middot; Env vars referenced: {report.code_refs_found}</div>
  <div class="cards">
    <div class="card"><div>Errors</div><div class="n" style="color:var(--err)">{report.error_count}</div></div>
    <div class="card"><div>Warnings</div><div class="n" style="color:var(--warn)">{report.warning_count}</div></div>
    <div class="card"><div>Info</div><div class="n" style="color:var(--info)">{report.info_count}</div></div>
    <div class="card"><div>Env Matrix Keys</div><div class="n">{len(report.matrix)}</div></div>
  </div>
  <div class="toolbar">
    <button class="active" onclick="filterSev('all',this)">All</button>
    <button onclick="filterSev('error',this)">Errors</button>
    <button onclick="filterSev('warning',this)">Warnings</button>
    <button onclick="filterSev('info',this)">Info</button>
    <input id="q" placeholder="Filter by rule, file, or message..." oninput="applyFilters()">
  </div>
  <table id="findings">
    <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr></thead>
    <tbody>{findings_body}</tbody>
  </table>
  <h2>Environment Variable Matrix</h2>
  <table>
    <thead><tr><th>Variable</th><th>.env.example</th><th>.env</th><th>Code</th><th>Infra</th><th>Status</th></tr></thead>
    <tbody>{matrix_body}</tbody>
  </table>
</div>
<script>
let curSev = 'all';
function filterSev(s, btn) {{
  curSev = s;
  document.querySelectorAll('.toolbar button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}}
function applyFilters() {{
  const q = document.getElementById('q').value.toLowerCase();
  document.querySelectorAll('#findings tbody tr[data-sev]').forEach(tr => {{
    const sevOk = curSev === 'all' || tr.dataset.sev === curSev;
    const txtOk = !q || tr.textContent.toLowerCase().includes(q);
    tr.style.display = (sevOk && txtOk) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
