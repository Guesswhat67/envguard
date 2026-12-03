"""Data models for findings, parsed env files, coverage matrix, and audit reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered by impact."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    """Single actionable issue discovered during an audit."""

    rule: str
    severity: Severity
    message: str
    file: str
    line: int | None = None
    hint: str | None = None
    preview: str | None = None
    commit: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "hint": self.hint,
            "preview": self.preview,
        }
        if self.commit:
            payload["commit"] = self.commit
        return payload


@dataclass(frozen=True)
class EnvEntry:
    """Single key-value definition parsed from an env file."""

    key: str
    value: str
    line: int
    raw_line: str
    quoted: bool = False


@dataclass
class EnvFile:
    """Parsed contents and structural metadata for a .env-style file."""

    path: str
    entries: dict[str, EnvEntry] = field(default_factory=dict)
    duplicates: list[tuple[str, int, int]] = field(default_factory=list)
    parse_warnings: list[tuple[int, str]] = field(default_factory=list)


@dataclass(frozen=True)
class EnvMatrixRow:
    """Cross-surface status of a single environment variable."""

    name: str
    in_example: bool
    in_local: bool
    in_code: bool
    in_infra: bool
    status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "in_example": self.in_example,
            "in_local": self.in_local,
            "in_code": self.in_code,
            "in_infra": self.in_infra,
            "status": self.status,
        }


@dataclass
class AuditReport:
    """Aggregated audit result across secrets, env drift, history, and code references."""

    root: str
    files_scanned: int
    env_files_checked: list[str]
    code_refs_found: int
    findings: list[Finding] = field(default_factory=list)
    matrix: list[EnvMatrixRow] = field(default_factory=list)
    commits_scanned: int = 0

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.INFO)

    def has_blocking_issues(self, fail_on_warning: bool = False) -> bool:
        if self.error_count > 0:
            return True
        return fail_on_warning and self.warning_count > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "commits_scanned": self.commits_scanned,
            "env_files_checked": self.env_files_checked,
            "code_refs_found": self.code_refs_found,
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
            },
            "matrix": [row.to_dict() for row in self.matrix],
            "findings": [item.to_dict() for item in self.findings],
        }
