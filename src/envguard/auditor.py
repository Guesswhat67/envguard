"""Orchestrates secret scanning, .env drift checks, gitignore safety, history, and matrix."""

from __future__ import annotations

import subprocess
from pathlib import Path

from envguard.code_refs import CodeEnvRef, collect_code_env_refs
from envguard.entropy import looks_like_placeholder, mask_secret
from envguard.env_parser import load_env_file
from envguard.history import scan_git_history
from envguard.ignore import IgnoreRules
from envguard.models import AuditReport, EnvFile, EnvMatrixRow, Finding, Severity
from envguard.patterns import SECRET_PATTERNS
from envguard.scanner import is_env_filename, iter_repo_files, scan_file, scan_staged_diff

EXAMPLE_CANDIDATES = (".env.example", ".env.template", ".env.sample")


def _find_example_file(root: Path) -> Path | None:
    for name in EXAMPLE_CANDIDATES:
        candidate = root / name
        if candidate.is_file():
            return candidate
    return None


def _is_git_repo(root: Path) -> bool:
    return (root / ".git").exists()


def _tracked_env_files(root: Path) -> list[str]:
    if not _is_git_repo(root):
        return []
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line for line in proc.stdout.splitlines() if is_env_filename(Path(line).name)]


def _check_gitignore(root: Path, has_local_env: bool) -> list[Finding]:
    findings: list[Finding] = []
    tracked = _tracked_env_files(root)
    for rel in tracked:
        findings.append(
            Finding(
                rule="git.tracked_env_file",
                severity=Severity.ERROR,
                message=f"Sensitive env file '{rel}' is tracked by git",
                file=rel,
                hint=f"Run 'git rm --cached {rel}' and add '.env*' to .gitignore.",
            )
        )

    gitignore = root / ".gitignore"
    if has_local_env and _is_git_repo(root):
        if not gitignore.is_file():
            findings.append(
                Finding(
                    rule="git.missing_gitignore",
                    severity=Severity.WARNING,
                    message="Local .env exists in a git repo with no .gitignore",
                    file=".gitignore",
                    hint="Add '.env' and '.env.*' (keeping '!.env.example') to .gitignore.",
                )
            )
        else:
            patterns = [
                line.strip()
                for line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            if not any(p in {".env", ".env*", ".env.*", "*.env"} for p in patterns):
                findings.append(
                    Finding(
                        rule="git.env_not_ignored",
                        severity=Severity.WARNING,
                        message=".gitignore does not explicitly ignore .env files",
                        file=".gitignore",
                        hint="Add '.env' and '.env.*' plus '!.env.example' to .gitignore.",
                    )
                )
    return findings


def _check_env_hygiene(env_file: EnvFile, is_example: bool) -> list[Finding]:
    findings: list[Finding] = []
    for key, first_line, dup_line in env_file.duplicates:
        findings.append(
            Finding(
                rule="env.duplicate_key",
                severity=Severity.WARNING,
                message=f"Duplicate key '{key}' (previously defined on line {first_line})",
                file=env_file.path,
                line=dup_line,
                hint="Remove the redundant entry to prevent silent overrides.",
            )
        )

    for line_no, msg in env_file.parse_warnings:
        findings.append(
            Finding(
                rule="env.syntax_warning",
                severity=Severity.WARNING,
                message=msg,
                file=env_file.path,
                line=line_no,
            )
        )

    if is_example:
        for entry in env_file.entries.values():
            if not entry.value or looks_like_placeholder(entry.value):
                continue
            for pattern in SECRET_PATTERNS:
                if pattern.regex.search(entry.value):
                    findings.append(
                        Finding(
                            rule="env.secret_in_example",
                            severity=Severity.ERROR,
                            message=f"Real {pattern.description} found in '{entry.key}' inside {env_file.path}",
                            file=env_file.path,
                            line=entry.line,
                            preview=mask_secret(entry.value),
                            hint="Replace committed example values with empty strings or obvious placeholders.",
                        )
                    )
                    break
    return findings


def build_env_matrix(
    example_keys: set[str],
    local_keys: set[str],
    refs: dict[str, list[CodeEnvRef]],
) -> list[EnvMatrixRow]:
    """Compute a unified coverage matrix across .env.example, .env, code, and infra."""
    code_keys = {k for k, lst in refs.items() if any(r.source_kind == "code" for r in lst)}
    infra_keys = {k for k, lst in refs.items() if any(r.source_kind == "infra" for r in lst)}
    all_keys = sorted(example_keys | local_keys | code_keys | infra_keys)

    rows: list[EnvMatrixRow] = []
    for name in all_keys:
        ex = name in example_keys
        loc = name in local_keys
        cd = name in code_keys
        inf = name in infra_keys
        if (cd or inf) and not ex and example_keys:
            status = "UNDOCUMENTED"
        elif ex and local_keys and not loc:
            status = "MISSING_LOCAL"
        elif ex and not (cd or inf) and (code_keys or infra_keys):
            status = "UNUSED"
        else:
            status = "OK"
        rows.append(
            EnvMatrixRow(
                name=name,
                in_example=ex,
                in_local=loc,
                in_code=cd,
                in_infra=inf,
                status=status,
            )
        )
    return rows


def run_audit(
    root: Path,
    staged_only: bool = False,
    history_commits: int = 0,
) -> AuditReport:
    """Run full secret, gitignore, .env drift, history, and code reference checks."""
    root = root.resolve()
    ignore_rules = IgnoreRules.from_root(root)
    findings: list[Finding] = []

    if staged_only:
        staged_findings, files_scanned = scan_staged_diff(root, ignore_rules=ignore_rules)
        return AuditReport(
            root=str(root),
            files_scanned=files_scanned,
            env_files_checked=[],
            code_refs_found=0,
            findings=staged_findings,
        )

    files_scanned = 0
    for path in iter_repo_files(root, ignore_rules=ignore_rules):
        files_scanned += 1
        rel = str(path.relative_to(root))
        if is_env_filename(path.name):
            continue
        findings.extend(scan_file(path, display_path=rel))

    commits_scanned = 0
    if history_commits > 0:
        history_findings, commits_scanned = scan_git_history(
            root, max_commits=history_commits, ignore_rules=ignore_rules
        )
        findings.extend(history_findings)

    example_path = _find_example_file(root)
    local_env_paths = [
        p for p in sorted(root.iterdir()) if p.is_file() and is_env_filename(p.name)
    ]

    findings.extend(_check_gitignore(root, has_local_env=bool(local_env_paths)))

    env_files_checked: list[str] = []
    example_env: EnvFile | None = None
    if example_path is not None:
        rel_ex = str(example_path.relative_to(root))
        env_files_checked.append(rel_ex)
        example_env = load_env_file(example_path, display_path=rel_ex)
        findings.extend(_check_env_hygiene(example_env, is_example=True))

    local_envs: list[EnvFile] = []
    local_keys: set[str] = set()
    for env_path in local_env_paths:
        rel_env = str(env_path.relative_to(root))
        env_files_checked.append(rel_env)
        parsed = load_env_file(env_path, display_path=rel_env)
        local_envs.append(parsed)
        local_keys.update(parsed.entries)
        findings.extend(_check_env_hygiene(parsed, is_example=False))

    example_keys = set(example_env.entries) if example_env is not None else set()
    if example_env is not None:
        for local_env in local_envs:
            keys_here = set(local_env.entries)
            for missing in sorted(example_keys - keys_here):
                findings.append(
                    Finding(
                        rule="env.missing_in_local",
                        severity=Severity.WARNING,
                        message=f"'{missing}' is documented in {example_env.path} but missing in {local_env.path}",
                        file=local_env.path,
                        hint=f"Add {missing}= to {local_env.path} before running locally.",
                    )
                )
            for undocumented in sorted(keys_here - example_keys):
                findings.append(
                    Finding(
                        rule="env.undocumented_in_example",
                        severity=Severity.WARNING,
                        message=f"'{undocumented}' exists in {local_env.path} but is missing from {example_env.path}",
                        file=example_env.path,
                        line=local_env.entries[undocumented].line,
                        hint="Run 'envguard sync-example' to add undocumented keys safely.",
                    )
                )

    code_refs = collect_code_env_refs(root, ignore_rules=ignore_rules)
    if example_env is not None:
        for var_name in sorted(set(code_refs) - example_keys):
            first_ref = code_refs[var_name][0]
            findings.append(
                Finding(
                    rule="code.undocumented_env_var",
                    severity=Severity.WARNING,
                    message=f"{first_ref.source_kind.title()} references '{var_name}' but it is absent from {example_env.path}",
                    file=first_ref.file,
                    line=first_ref.line,
                    hint=f"Document '{var_name}=' in {example_env.path} or run 'envguard sync-example'.",
                )
            )
        for unused in sorted(example_keys - set(code_refs)):
            if code_refs:
                entry = example_env.entries[unused]
                findings.append(
                    Finding(
                        rule="env.unused_example_key",
                        severity=Severity.INFO,
                        message=f"'{unused}' in {example_env.path} has no detected code or infra reference",
                        file=example_env.path,
                        line=entry.line,
                    )
                )

    matrix = build_env_matrix(example_keys=example_keys, local_keys=local_keys, refs=code_refs)
    return AuditReport(
        root=str(root),
        files_scanned=files_scanned,
        env_files_checked=env_files_checked,
        code_refs_found=len(code_refs),
        findings=findings,
        matrix=matrix,
        commits_scanned=commits_scanned,
    )


def sync_env_example(root: Path, dry_run: bool = False) -> tuple[Path, list[str]]:
    """Safely append missing keys from .env and code/infra refs to .env.example."""
    root = root.resolve()
    ignore_rules = IgnoreRules.from_root(root)
    example_path = _find_example_file(root) or (root / ".env.example")
    existing = (
        load_env_file(example_path, display_path=example_path.name)
        if example_path.is_file()
        else EnvFile(example_path.name)
    )

    discovered_keys: set[str] = set(collect_code_env_refs(root, ignore_rules=ignore_rules))
    local_env = root / ".env"
    if local_env.is_file():
        discovered_keys.update(load_env_file(local_env, display_path=".env").entries)

    missing = sorted(discovered_keys - set(existing.entries))
    if not missing or dry_run:
        return example_path, missing

    prior = example_path.read_text(encoding="utf-8") if example_path.is_file() else ""
    prefix = "" if (not prior or prior.endswith("\n")) else "\n"
    section = "\n".join(f"{key}=" for key in missing) + "\n"
    example_path.write_text(prior + prefix + section, encoding="utf-8")
    return example_path, missing
