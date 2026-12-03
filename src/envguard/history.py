"""Git commit history secret scanner."""

from __future__ import annotations

import subprocess
from pathlib import Path

from envguard.ignore import IgnoreRules
from envguard.models import Finding
from envguard.scanner import parse_unified_diff_added_lines, scan_diff_map

_COMMIT_MARKER = "ENVGUARD_COMMIT:"


def scan_git_history(
    root: Path,
    max_commits: int = 50,
    ignore_rules: IgnoreRules | None = None,
) -> tuple[list[Finding], int]:
    """Scan recent git commits for secrets that remain reachable in commit history."""
    if not (root / ".git").exists():
        raise RuntimeError(f"not a git repository: {root}")

    proc = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "log",
            f"-n{max_commits}",
            "--patch",
            "--unified=0",
            "--no-color",
            f"--format={_COMMIT_MARKER}%h",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        # Empty repo with no commits yet is not an error.
        if "does not have any commits yet" in proc.stderr:
            return [], 0
        raise RuntimeError(proc.stderr.strip() or "git log failed")

    sections: list[tuple[str, str]] = []
    current_sha: str | None = None
    buffer: list[str] = []

    for line in proc.stdout.splitlines():
        if line.startswith(_COMMIT_MARKER):
            if current_sha is not None:
                sections.append((current_sha, "\n".join(buffer)))
            current_sha = line[len(_COMMIT_MARKER) :].strip()
            buffer = []
        else:
            buffer.append(line)
    if current_sha is not None:
        sections.append((current_sha, "\n".join(buffer)))

    findings: list[Finding] = []
    seen_history_keys: set[tuple[str, str, str | None]] = set()
    for sha, patch_text in sections:
        added_map = parse_unified_diff_added_lines(patch_text)
        for item in scan_diff_map(added_map, ignore_rules=ignore_rules, commit=sha):
            dedupe = (item.file, item.rule, item.preview)
            if dedupe in seen_history_keys:
                continue
            seen_history_keys.add(dedupe)
            findings.append(
                Finding(
                    rule="git.history_secret",
                    severity=item.severity,
                    message=f"{item.message} in commit {sha}",
                    file=item.file,
                    line=item.line,
                    preview=item.preview,
                    hint="Rotate the exposed credential and scrub git history with git-filter-repo or BFG.",
                    commit=sha,
                )
            )
    return findings, len(sections)
