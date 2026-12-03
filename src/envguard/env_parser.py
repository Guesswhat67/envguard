"""Strict .env file parser with hygiene and drift checks."""

from __future__ import annotations

import re
from pathlib import Path

from envguard.models import EnvEntry, EnvFile

_KEY_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


def _strip_inline_comment(value: str) -> str:
    """Strip unquoted inline comments (`KEY=val # comment`)."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(value):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].rstrip()
    return value.strip()


def _unquote(value: str) -> tuple[str, bool]:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1], True
    return value, False


def parse_env_text(text: str, path: str = ".env") -> EnvFile:
    """Parse dotenv content while tracking duplicates and formatting issues."""
    env_file = EnvFile(path=path)
    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _KEY_RE.match(stripped)
        if not match:
            env_file.parse_warnings.append((line_no, "Malformed assignment; expected KEY=VALUE"))
            continue

        key, raw_val = match.group(1), match.group(2).strip()
        cleaned = _strip_inline_comment(raw_val)
        value, quoted = _unquote(cleaned)

        if not quoted and any(ch.isspace() for ch in value):
            env_file.parse_warnings.append(
                (line_no, f"Unquoted whitespace in value for '{key}'; wrap in quotes")
            )

        if key in env_file.entries:
            env_file.duplicates.append((key, env_file.entries[key].line, line_no))

        env_file.entries[key] = EnvEntry(
            key=key,
            value=value,
            line=line_no,
            raw_line=raw,
            quoted=quoted,
        )
    return env_file


def load_env_file(path: Path, display_path: str | None = None) -> EnvFile:
    """Load and parse an env file from disk."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_env_text(text, path=display_path or str(path))
