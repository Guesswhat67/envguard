# envguard

Zero-dependency Python CLI that catches leaked secrets, `.env` drift, tracked env files, and undocumented environment variables before they hit git history.

## Features

- **Secret detection** across files and `git diff --cached` (`--staged`): AWS keys, GitHub tokens, Stripe live keys, OpenAI/Anthropic/Google keys, Slack/Hugging Face tokens, private key headers, database URIs with passwords, and high-entropy assignments.
- **`.env` vs `.env.example` drift detection**: flags missing local keys, undocumented keys, duplicate definitions, syntax warnings, and real secrets accidentally committed inside `.env.example`.
- **Polyglot code reference cross-check**: scans Python, JavaScript/TypeScript, Go, Kotlin/Java, and Rust source files (`os.environ`, `process.env`, `import.meta.env`, `os.Getenv`, `System.getenv`, `std::env::var`) to catch env vars used in code but omitted from `.env.example`.
- **Git safety checks**: detects `.env` files already tracked by git or missing from `.gitignore`.
- **Safe `.env.example` sync**: `envguard sync-example` appends missing keys with empty values—never copying real secret values.
- **Pre-commit hook & CI formats**: supports `--format text`, `--format json`, and `--format github` annotations, plus one-command `install-hook`.
- **Zero runtime dependencies**: Python 3.10+ standard library only.

## Installation

```bash
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m envguard check .
```

## Quick Start

Run a full repository audit:

```bash
envguard check .
```

Fail on warnings as well as errors (useful in CI):

```bash
envguard check . --strict
```

Scan only staged changes in a pre-commit hook:

```bash
envguard check --staged
```

Install the git pre-commit hook automatically:

```bash
envguard install-hook
```

Sync missing keys from `.env` and source code into `.env.example` without exposing values:

```bash
envguard sync-example --dry-run
envguard sync-example
```

Emit JSON or GitHub Actions annotations:

```bash
envguard check . --format json
envguard check . --format github
```

## Ignoring Intentional Test Strings

Add `# envguard:ignore` on a line containing a deliberate dummy value:

```python
DUMMY_KEY = "example_only"  # envguard:ignore
```

## Project Layout

```text
src/envguard/
  auditor.py     # Orchestrates secrets, gitignore, .env drift, and code cross-checks
  cli.py         # Subcommands: check, sync-example, install-hook
  code_refs.py   # Polyglot env var extraction across Python, JS/TS, Go, JVM, Rust
  entropy.py     # Shannon entropy and placeholder filtering
  env_parser.py  # Strict .env parser (quotes, exports, inline comments, duplicates)
  formatter.py   # Text, JSON, and GitHub Actions renderers
  models.py      # Finding, EnvFile, and AuditReport dataclasses
  patterns.py    # Curated secret regexes and generic credential patterns
  scanner.py     # Repo file walker and staged git diff scanner
tests/
  test_envguard.py
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT
