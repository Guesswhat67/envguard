"""Tests for envguard parsers, secret detection, drift audits, and CLI."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from envguard.auditor import run_audit, sync_env_example
from envguard.cli import main
from envguard.entropy import is_high_entropy_secret, mask_secret, shannon_entropy
from envguard.env_parser import parse_env_text
from envguard.models import Severity
from envguard.scanner import scan_text_lines


def _aws_dummy() -> str:
    return "AKIA" + "9X8Y7Z6W5V4U3T2S"


def _gh_dummy() -> str:
    return "ghp_" + "A1b2C3d4E5f6" * 3


def _stripe_dummy() -> str:
    return "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"


def _pem_dummy() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


class EnvParserTests(unittest.TestCase):
    def test_parses_quotes_exports_comments_and_duplicates(self) -> None:
        raw = "\n".join(
            [
                "# comment",
                "export PORT=8080 # inline comment",
                'API_URL="https://example.com#frag"',
                "PORT=9090",
                "UNQUOTED=hello world",
                "BADLINE",
            ]
        )
        parsed = parse_env_text(raw, path=".env")
        self.assertEqual(parsed.entries["PORT"].value, "9090")
        self.assertEqual(parsed.entries["API_URL"].value, "https://example.com#frag")
        self.assertEqual(parsed.duplicates, [("PORT", 2, 4)])
        self.assertEqual(len(parsed.parse_warnings), 2)


class EntropyAndScannerTests(unittest.TestCase):
    def test_entropy_and_placeholder_filtering(self) -> None:
        self.assertGreater(shannon_entropy("aB9$kL2mP8qR5tW1zX7c"), 3.8)
        self.assertFalse(is_high_entropy_secret("your_super_secret_api_key_here"))
        self.assertTrue(is_high_entropy_secret("aB9kL2mP8qR5tW1zX7cV4nM6"))
        self.assertEqual(mask_secret("1234567890abcdef"), "1234...cdef")

    def test_detects_known_patterns_and_honors_ignore_marker(self) -> None:
        lines = [
            (1, f"AWS_ACCESS_KEY_ID={_aws_dummy()}"),
            (2, f'GITHUB_TOKEN="{_gh_dummy()}"'),
            (3, f'STRIPE="{_stripe_dummy()}"'),
            (4, _pem_dummy()),
            (5, f"IGNORED={_aws_dummy()} # envguard:ignore"),
            (6, 'CLIENT_SECRET = "' + "x9K2mP7qR4t" + 'W8zL1cV6nB3"'),
        ]
        findings = scan_text_lines(lines, display_path="config.py")
        rules = [f.rule for f in findings]
        self.assertIn("secret.aws_access_key", rules)
        self.assertIn("secret.github_token", rules)
        self.assertIn("secret.stripe_live_key", rules)
        self.assertIn("secret.private_key_header", rules)
        self.assertIn("secret.high_entropy_assignment", rules)
        self.assertNotIn(5, [f.line for f in findings])


class AuditorAndCliTests(unittest.TestCase):
    def test_detects_env_drift_code_refs_and_syncs_example(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("DATABASE_URL=\nOLD_KEY=\n", encoding="utf-8")
            (root / ".env").write_text(
                "DATABASE_URL=postgres://localhost/app\nLOCAL_ONLY=secret_val\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                'import os\ndb = os.environ["DATABASE_URL"]\napi = os.getenv("GEMINI_API_KEY")\n',
                encoding="utf-8",
            )

            report = run_audit(root)
            rules = {f.rule for f in report.findings}
            self.assertIn("env.missing_in_local", rules)
            self.assertIn("env.undocumented_in_example", rules)
            self.assertIn("code.undocumented_env_var", rules)
            self.assertIn("env.unused_example_key", rules)

            example_path, added = sync_env_example(root)
            self.assertEqual(added, ["GEMINI_API_KEY", "LOCAL_ONLY"])
            updated = example_path.read_text(encoding="utf-8")
            self.assertIn("GEMINI_API_KEY=\n", updated)
            self.assertIn("LOCAL_ONLY=\n", updated)
            self.assertNotIn("secret_val", updated)

    def test_staged_diff_scan_blocks_secret_and_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Dev"], cwd=root, check=True)

            secret_file = root / "leak.py"
            secret_file.write_text(f'TOKEN = "{_gh_dummy()}"\n', encoding="utf-8")
            subprocess.run(["git", "add", "leak.py"], cwd=root, check=True)

            report = run_audit(root, staged_only=True)
            self.assertEqual(report.error_count, 1)
            self.assertEqual(report.findings[0].severity, Severity.ERROR)
            self.assertEqual(report.findings[0].file, "leak.py")

            payload = json.loads(json.dumps(report.to_dict()))
            self.assertEqual(payload["summary"]["errors"], 1)

            rc = main(["check", str(root), "--staged", "--format", "github"])
            self.assertEqual(rc, 1)

    def test_install_hook_creates_executable_pre_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
            rc = main(["install-hook", str(root)])
            self.assertEqual(rc, 0)
            hook = root / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook.is_file())
            self.assertIn("envguard check --staged", hook.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
