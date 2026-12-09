# envguard

[![CI](https://github.com/Guesswhat67/envguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Guesswhat67/envguard/actions/workflows/ci.yml)

Zero-dependency Python CLI and MCP server that catches leaked secrets (including xAI/Grok keys), `.env` drift, git history exposures, and undocumented environment variables across source code, Docker, and CI workflows.

## Capabilities

- **Secret detection (working tree, `--staged`, and `--history`)**:
  - Identifies AWS keys, GitHub PATs, Stripe live keys, xAI/Grok, OpenAI, Anthropic, and Google keys, Slack/Hugging Face tokens, PEM private key headers, DB URIs with embedded passwords, and high-entropy assignments.
  - Scans `git diff --cached` in pre-commit hooks (`--staged`) and recent commit patches (`--history N`) to catch credentials removed in later commits but still exposed in git history.
- **`.env` vs `.env.example` drift & hygiene**:
  - Flags missing local keys, undocumented keys, duplicate definitions, syntax warnings, tracked `.env` files, missing `.gitignore` entries, and real credentials committed inside `.env.example`.
- **Polyglot code + infra environment cross-check**:
  - Extracts references from Python, JS/TS, Go, Kotlin/Java, Rust, `Dockerfile` (`ENV`/`ARG`), `docker-compose*.yml`, and `.github/workflows/*.yml`.
  - Produces a unified coverage matrix (`envguard matrix`) showing where each variable is declared vs. consumed.
- **Ignore rules & safe syncing**:
  - Supports `.envguardignore` glob patterns plus inline `# envguard:ignore` comments.
  - `envguard sync-example` appends missing keys to `.env.example` with empty values—never copying real secret values.
- **CI & security reporting formats**:
  - Outputs terminal text, JSON, GitHub Actions annotations, **SARIF v2.1.0** (`--format sarif`) for GitHub Code Scanning, and self-contained interactive **HTML** dashboards (`--format html --out report.html`).

- **MCP Server for AI Coding Agents (`envguard mcp`)**:
  - Zero-dependency stdio Model Context Protocol (MCP) server exposing `envguard_check`, `envguard_matrix`, and `envguard_sync_example` so coding agents (Grok Build, Cursor, Claude) audit repos before committing or leaking `.env` secrets.

- **Optional Grok Remediation (`envguard explain`)**:
  - Uses `XAI_API_KEY` (stdlib `urllib`, zero extra dependencies) to send redacted finding metadata to Grok and return concrete rotation and cleanup steps—never sending raw secret values.

## Installation

```bash
pip install git+https://github.com/Guesswhat67/envguard.git
# or run without installing:
uvx --from git+https://github.com/Guesswhat67/envguard.git envguard mcp
```

Or install from source (Python 3.10+):

```bash
pip install -e .
PYTHONPATH=src python3 -m envguard check .
```

## CLI Usage

```bash
# Audit repository (fails on errors)
envguard check .

# Fail on warnings too (CI mode)
envguard check . --strict

# Scan staged git changes + last 50 commits
envguard check --staged
envguard check . --history 50

# View cross-surface environment variable coverage matrix
envguard matrix .
envguard matrix . --format json

# Generate SARIF 2.1.0 or standalone HTML dashboard
envguard check . --format sarif --out envguard.sarif
envguard check . --format html --out envguard-report.html

# Initialize .envguardignore + .env.example, sync keys, or install git hook
envguard init
envguard sync-example --dry-run
envguard sync-example
envguard install-hook

# Start stdio MCP server or auto-configure Grok Build / Cursor / Claude
envguard mcp
envguard setup-mcp --client grok
envguard setup-mcp --client all --uvx

# Ask Grok for redacted remediation steps (requires XAI_API_KEY)
envguard explain .
```

## MCP Integration (Grok Build / Coding Agents)

Add `envguard` to your MCP client configuration so your agent can check for leaked xAI/Grok keys and `.env` drift automatically:

```json
{
  "mcpServers": {
    "envguard": {
      "command": "envguard",
      "args": ["mcp"]
    }
  }
}
```

## Architecture

```text
src/envguard/
  auditor.py     # Orchestrates secrets, gitignore, .env drift, history, and matrix
  cli.py         # Subcommands: check, matrix, sync-example, init, install-hook, mcp
  code_refs.py   # Polyglot env var extraction (Python, JS/TS, Go, JVM, Rust, Docker, CI)
  entropy.py     # Shannon entropy and placeholder filtering
  env_parser.py  # Strict .env parser (quotes, exports, inline comments, duplicates)
  formatter.py   # Text, JSON, GitHub Actions, SARIF 2.1.0, Matrix, and HTML renderers
  grok_explain.py # Optional stdlib-only Grok (xAI) redacted remediation advisor
  history.py     # Git commit history secret scanner
  ignore.py      # .envguardignore glob matcher
  mcp_server.py  # Zero-dependency stdio MCP server for coding agents
  mcp_setup.py   # Auto-configures mcpServers.envguard for Grok Build, Cursor, Claude
  models.py      # Finding, EnvFile, EnvMatrixRow, and AuditReport models
  patterns.py    # Curated secret signatures and generic assignment detectors
  scanner.py     # Repo walker, unified diff parser, and line scanner
tests/
  test_envguard.py
  test_advanced_features.py
  test_mcp_and_xai.py
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT
