"""Ignore-file matching (.envguardignore) using standard library fnmatch."""

from __future__ import annotations

import fnmatch
from pathlib import Path


class IgnoreRules:
    """Loads and evaluates glob patterns from `.envguardignore`."""

    def __init__(self, patterns: tuple[str, ...] = ()) -> None:
        self.patterns = patterns

    @classmethod
    def from_root(cls, root: Path) -> IgnoreRules:
        ignore_path = root / ".envguardignore"
        if not ignore_path.is_file():
            return cls(())
        loaded: list[str] = []
        for raw in ignore_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            loaded.append(line.lstrip("/"))
        return cls(tuple(loaded))

    def is_ignored(self, rel_path: str) -> bool:
        normalized = rel_path.replace("\\", "/").lstrip("./")
        basename = Path(normalized).name
        for pattern in self.patterns:
            clean = pattern.rstrip("/")
            if pattern.endswith("/") and (normalized == clean or normalized.startswith(f"{clean}/")):
                return True
            if fnmatch.fnmatch(normalized, clean) or fnmatch.fnmatch(basename, clean):
                return True
            if normalized.startswith(f"{clean}/"):
                return True
        return False
