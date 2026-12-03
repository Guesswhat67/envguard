"""Extract referenced environment variables across polyglot source files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from envguard.scanner import iter_repo_files

# Standard runtime/CI variables developers rarely define in .env.example.
BUILTIN_ENV_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "SHELL",
        "PWD",
        "TMPDIR",
        "TERM",
        "LANG",
        "LC_ALL",
        "CI",
        "GITHUB_ACTIONS",
        "GITHUB_SHA",
        "GITHUB_REF",
        "GITHUB_WORKSPACE",
        "GITHUB_TOKEN",
        "NODE_ENV",
        "PYTHONPATH",
        "VIRTUAL_ENV",
        "TZ",
        "NO_COLOR",
    }
)

_PY_PATTERNS = (
    re.compile(r"""os\.environ\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
    re.compile(r"""os\.environ\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""),
    re.compile(r"""os\.getenv\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
)

_JS_PATTERNS = (
    re.compile(r"""process\.env\.([A-Za-z_][A-Za-z0-9_]*)"""),
    re.compile(r"""process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""),
    re.compile(r"""import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)"""),
    re.compile(r"""Deno\.env\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
)

_GO_PATTERNS = (
    re.compile(r"""os\.(?:Getenv|LookupEnv)\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)"""),
)

_JVM_PATTERNS = (
    re.compile(r"""System\.getenv\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)"""),
)

_RUST_PATTERNS = (
    re.compile(r"""std::env::var(?:_os)?\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)"""),
    re.compile(r"""env!\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)"""),
)

_PATTERNS_BY_EXT: dict[str, tuple[re.Pattern[str], ...]] = {
    ".py": _PY_PATTERNS,
    ".js": _JS_PATTERNS,
    ".mjs": _JS_PATTERNS,
    ".cjs": _JS_PATTERNS,
    ".ts": _JS_PATTERNS,
    ".tsx": _JS_PATTERNS,
    ".jsx": _JS_PATTERNS,
    ".go": _GO_PATTERNS,
    ".kt": _JVM_PATTERNS,
    ".kts": _JVM_PATTERNS,
    ".java": _JVM_PATTERNS,
    ".rs": _RUST_PATTERNS,
}


@dataclass(frozen=True)
class CodeEnvRef:
    """Location where source code reads an environment variable."""

    name: str
    file: str
    line: int


def collect_code_env_refs(root: Path) -> dict[str, list[CodeEnvRef]]:
    """Map environment variable names to their source code call sites."""
    refs: dict[str, list[CodeEnvRef]] = {}
    for path in iter_repo_files(root):
        patterns = _PATTERNS_BY_EXT.get(path.suffix.lower())
        if not patterns:
            continue
        rel = str(path.relative_to(root))
        # Skip unit tests so test fixtures do not pollute app config requirements.
        if rel.startswith("tests/") or "/tests/" in rel or rel.endswith(("_test.go", ".test.ts", ".test.js")):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for line_no, line in enumerate(text.splitlines(), start=1):
            for pattern in patterns:
                for match in pattern.finditer(line):
                    var_name = match.group(1)
                    if var_name in BUILTIN_ENV_VARS:
                        continue
                    refs.setdefault(var_name, []).append(
                        CodeEnvRef(name=var_name, file=rel, line=line_no)
                    )
    return refs
