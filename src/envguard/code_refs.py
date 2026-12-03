"""Extract referenced environment variables across source code, Docker, and CI configs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from envguard.ignore import IgnoreRules
from envguard.scanner import iter_repo_files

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
        "PORT",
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

_DOCKER_PATTERNS = (
    re.compile(r"""^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\b"""),
)

_YAML_ENV_PATTERNS = (
    re.compile(r"""\$\{\{\s*(?:secrets|vars|env)\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"""),
    re.compile(r"""\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-+?][^}]*)?\}"""),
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
    """Location where code, Docker, or CI config references an environment variable."""

    name: str
    file: str
    line: int
    source_kind: str = "code"  # "code" or "infra"


def _classify_patterns(path: Path, rel: str) -> tuple[tuple[re.Pattern[str], ...], str] | None:
    name_lower = path.name.lower()
    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return _DOCKER_PATTERNS, "infra"
    if path.suffix.lower() in {".yml", ".yaml"}:
        if (
            "docker-compose" in name_lower
            or name_lower in {"compose.yml", "compose.yaml"}
            or rel.startswith(".github/workflows/")
        ):
            return _YAML_ENV_PATTERNS, "infra"
        return None
    patterns = _PATTERNS_BY_EXT.get(path.suffix.lower())
    if patterns:
        return patterns, "code"
    return None


def collect_code_env_refs(
    root: Path, ignore_rules: IgnoreRules | None = None
) -> dict[str, list[CodeEnvRef]]:
    """Map environment variable names to their code and infra call sites."""
    refs: dict[str, list[CodeEnvRef]] = {}
    for path in iter_repo_files(root, ignore_rules=ignore_rules):
        rel = str(path.relative_to(root))
        if rel.startswith("tests/") or "/tests/" in rel or rel.endswith(("_test.go", ".test.ts", ".test.js")):
            continue

        resolved = _classify_patterns(path, rel)
        if not resolved:
            continue
        patterns, source_kind = resolved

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
                        CodeEnvRef(name=var_name, file=rel, line=line_no, source_kind=source_kind)
                    )
    return refs
