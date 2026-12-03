"""Repository and staged-diff scanner for leaked secrets."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Iterable

from envguard.entropy import is_high_entropy_secret, looks_like_placeholder, mask_secret
from envguard.ignore import IgnoreRules
from envguard.models import Finding, Severity
from envguard.patterns import GENERIC_ASSIGNMENT_RE, SECRET_PATTERNS

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        "target",
        ".gradle",
        ".idea",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".jar",
        ".apk",
        ".so",
        ".dylib",
        ".exe",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".onnx",
        ".tflite",
        ".sqlite",
        ".db",
        ".mp3",
        ".mp4",
    }
)

IGNORE_MARKER = "envguard:ignore"


def is_env_filename(name: str) -> bool:
    """Return True if filename is an env file (excluding example/template files)."""
    lowered = name.lower()
    if lowered in {".env.example", ".env.template", ".env.sample", ".env.schema"}:
        return False
    return lowered == ".env" or lowered.startswith(".env.")


def iter_repo_files(
    root: Path,
    max_bytes: int = 1_000_000,
    ignore_rules: IgnoreRules | None = None,
) -> Iterable[Path]:
    """Yield text-like files inside root while pruning build/vendor/ignored paths."""
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel_path.parts):
            continue
        if ignore_rules and ignore_rules.is_ignored(str(rel_path)):
            continue
        if path.suffix.lower() in BINARY_EXTENSIONS:
            continue
        try:
            if path.stat().st_size > max_bytes:
                continue
        except OSError:
            continue
        yield path


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def scan_text_lines(
    lines: Iterable[tuple[int, str]],
    display_path: str,
    commit: str | None = None,
) -> list[Finding]:
    """Scan numbered lines for known secret patterns and high-entropy assignments."""
    findings: list[Finding] = []
    seen_spans: set[tuple[int, str]] = set()

    for line_no, line in lines:
        if IGNORE_MARKER in line:
            continue

        matched_tokens: set[str] = set()
        for pattern in SECRET_PATTERNS:
            for match in pattern.regex.finditer(line):
                token = match.group(1)
                if looks_like_placeholder(token):
                    continue
                dedupe_key = (line_no, pattern.rule)
                if dedupe_key in seen_spans:
                    continue
                seen_spans.add(dedupe_key)
                matched_tokens.add(token)
                findings.append(
                    Finding(
                        rule=pattern.rule,
                        severity=Severity.ERROR,
                        message=f"Potential {pattern.description} detected",
                        file=display_path,
                        line=line_no,
                        preview=mask_secret(token),
                        hint="Move secret to untracked .env or secret manager, or mark intentional dummy with '# envguard:ignore'.",
                        commit=commit,
                    )
                )

        for match in GENERIC_ASSIGNMENT_RE.finditer(line):
            var_name, _, value = match.group(1), match.group(2), match.group(3)
            if value in matched_tokens or any(tok in value for tok in matched_tokens):
                continue
            if not is_high_entropy_secret(value):
                continue
            dedupe_key = (line_no, "secret.high_entropy_assignment")
            if dedupe_key in seen_spans:
                continue
            seen_spans.add(dedupe_key)
            findings.append(
                Finding(
                    rule="secret.high_entropy_assignment",
                    severity=Severity.ERROR,
                    message=f"High-entropy credential assigned to '{var_name}'",
                    file=display_path,
                    line=line_no,
                    preview=mask_secret(value),
                    hint="Load sensitive values from environment variables instead of hardcoding.",
                    commit=commit,
                )
            )

    return findings


def scan_file(path: Path, display_path: str) -> list[Finding]:
    """Read a file safely and scan its contents for secrets."""
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if _is_binary_bytes(raw[:4096]):
        return []
    text = raw.decode("utf-8", errors="replace")
    return scan_text_lines(enumerate(text.splitlines(), start=1), display_path=display_path)


def parse_unified_diff_added_lines(diff_text: str) -> dict[str, list[tuple[int, str]]]:
    """Parse added lines per file from `git diff --unified=0` output."""
    current_file: str | None = None
    current_line = 0
    added: dict[str, list[tuple[int, str]]] = {}

    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:]
            added.setdefault(current_file, [])
        elif raw.startswith("+++ /dev/null"):
            current_file = None
        elif raw.startswith("@@ "):
            plus_part = raw.split("+", 1)[1].split(" ", 1)[0]
            start_str = plus_part.split(",", 1)[0]
            current_line = int(start_str)
        elif raw.startswith("+") and not raw.startswith("+++") and current_file is not None:
            added[current_file].append((current_line, raw[1:]))
            current_line += 1
    return added


def scan_diff_map(
    added_by_file: dict[str, list[tuple[int, str]]],
    ignore_rules: IgnoreRules | None = None,
    commit: str | None = None,
) -> list[Finding]:
    """Scan mapped diff lines while respecting binary extensions and ignore rules."""
    findings: list[Finding] = []
    for file_path, lines in added_by_file.items():
        if Path(file_path).suffix.lower() in BINARY_EXTENSIONS:
            continue
        if ignore_rules and ignore_rules.is_ignored(file_path):
            continue
        findings.extend(scan_text_lines(lines, display_path=file_path, commit=commit))
    return findings


def scan_staged_diff(
    root: Path, ignore_rules: IgnoreRules | None = None
) -> tuple[list[Finding], int]:
    """Scan only added lines in `git diff --cached` for pre-commit usage."""
    proc = subprocess.run(
        ["git", "-C", str(root), "diff", "--cached", "--unified=0", "--no-color"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git diff --cached failed")

    staged_lines = parse_unified_diff_added_lines(proc.stdout)
    findings = scan_diff_map(staged_lines, ignore_rules=ignore_rules)
    return findings, len(staged_lines)
