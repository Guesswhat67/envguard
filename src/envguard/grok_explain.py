"""Optional Grok (xAI) remediation advisor using Python stdlib only."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from envguard import __version__
from envguard.models import AuditReport

XAI_CHAT_COMPLETIONS_URL = "https://api.x.ai/v1/chat/completions"
DEFAULT_GROK_MODEL = "grok-3-mini"


def build_redacted_prompt(report: AuditReport) -> str:
    """Summarize audit findings without exposing raw secret values."""
    lines = [
        f"Files scanned: {report.files_scanned}, Code refs found: {report.code_refs_found}",
        "Findings (redacted):",
    ]
    for f in report.findings[:25]:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        lines.append(f"- [{f.severity.value.upper()}] {f.rule} at {loc} — {f.message}")
    if len(report.findings) > 25:
        lines.append(f"... and {len(report.findings) - 25} more findings.")
    lines.append(
        "\nProvide concise, actionable remediation steps: "
        "(1) which credentials to rotate immediately, "
        "(2) exact .gitignore / .env.example / git-history cleanup commands, "
        "(3) CI prevention."
    )
    return "\n".join(lines)


def explain_findings(
    report: AuditReport,
    api_key: str | None = None,
    model: str = DEFAULT_GROK_MODEL,
    endpoint: str = XAI_CHAT_COMPLETIONS_URL,
    timeout: int = 20,
) -> str:
    """Call xAI Grok Chat Completions API to generate remediation steps."""
    if not report.findings:
        return "No issues found — nothing to remediate."

    key = api_key or os.environ.get("XAI_API_KEY", "").strip()
    if not key:
        raise RuntimeError("XAI_API_KEY is not set. Export XAI_API_KEY to use 'envguard explain'.")

    payload: dict[str, Any] = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are an AppSec engineer. Give terse, concrete remediation steps "
                    "for leaked secrets, .env drift, and git history exposures."
                ),
            },
            {"role": "user", "content": build_redacted_prompt(report)},
        ],
    }

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
            "User-Agent": f"envguard/{__version__}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"xAI API error ({exc.code}): {detail[:300]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"xAI API request failed: {exc.reason}") from exc

    choices = body.get("choices") or []
    if not choices:
        raise RuntimeError("xAI API returned no choices.")
    content = (choices[0].get("message") or {}).get("content", "").strip()
    if not content:
        raise RuntimeError("xAI API returned an empty response.")
    return content
