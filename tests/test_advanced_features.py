"""Tests for ignore rules, Docker/CI refs, git history scanning, SARIF, HTML, and matrix."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from envguard.auditor import run_audit
from envguard.cli import main
from envguard.code_refs import collect_code_env_refs
from envguard.formatter import format_html, format_matrix, format_sarif
from envguard.ignore import IgnoreRules


def _gh_dummy() -> str:
    return "ghp_" + "Z9y8X7w6V5u4" * 3


class IgnoreAndInfraTests(unittest.TestCase):
    def test_envguardignore_skips_matching_files_and_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".envguardignore").write_text("fixtures/\n*.generated.py\n", encoding="utf-8")
            (root / "fixtures").mkdir()
            (root / "fixtures" / "bad.py").write_text(f'TOKEN = "{_gh_dummy()}"\n', encoding="utf-8")
            (root / "auto.generated.py").write_text(f'TOKEN = "{_gh_dummy()}"\n', encoding="utf-8")
            (root / "clean.py").write_text("print('ok')\n", encoding="utf-8")

            rules = IgnoreRules.from_root(root)
            self.assertTrue(rules.is_ignored("fixtures/bad.py"))
            self.assertTrue(rules.is_ignored("sub/auto.generated.py"))
            self.assertFalse(rules.is_ignored("clean.py"))

            report = run_audit(root)
            self.assertEqual(report.error_count, 0)

    def test_extracts_docker_compose_and_workflow_env_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text("FROM python:3.12\nENV APP_ENV=prod\nARG BUILD_SHA\n", encoding="utf-8")
            (root / "docker-compose.yml").write_text(
                "services:\n  api:\n    environment:\n      - DATABASE_URL=${DATABASE_URL}\n",
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "deploy.yml").write_text(
                "steps:\n  - run: echo hi\n    env:\n      KEY: ${{ secrets.DEPLOY_KEY }}\n",
                encoding="utf-8",
            )

            refs = collect_code_env_refs(root)
            self.assertIn("APP_ENV", refs)
            self.assertIn("BUILD_SHA", refs)
            self.assertIn("DATABASE_URL", refs)
            self.assertIn("DEPLOY_KEY", refs)
            self.assertEqual(refs["DEPLOY_KEY"][0].source_kind, "infra")


class HistoryAndFormatterTests(unittest.TestCase):
    def test_git_history_catches_deleted_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Dev"], cwd=root, check=True)

            secret_file = root / "settings.py"
            secret_file.write_text(f'GH_TOKEN = "{_gh_dummy()}"\n', encoding="utf-8")
            subprocess.run(["git", "add", "settings.py"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-m", "add secret"], cwd=root, check=True, capture_output=True)

            # Delete the secret in a follow-up commit; working tree looks clean, history is still exposed.
            secret_file.write_text("GH_TOKEN = ''\n", encoding="utf-8")
            subprocess.run(["git", "add", "settings.py"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-m", "remove secret"], cwd=root, check=True, capture_output=True)

            clean_tree = run_audit(root, history_commits=0)
            self.assertEqual(clean_tree.error_count, 0)

            with_history = run_audit(root, history_commits=10)
            self.assertEqual(with_history.commits_scanned, 2)
            self.assertEqual(with_history.error_count, 1)
            self.assertEqual(with_history.findings[0].rule, "git.history_secret")

    def test_sarif_html_escaping_matrix_and_init_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
            (root / "<img onerror=alert(1)>.py").write_text(
                'import os\nos.getenv("EXTRA_VAR")\n', encoding="utf-8"
            )
            report = run_audit(root)

            sarif = json.loads(format_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "envguard")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

            rendered_html = format_html(report)
            self.assertNotIn("<img onerror=alert(1)>", rendered_html)
            self.assertIn("&lt;img onerror=alert(1)&gt;", rendered_html)

            matrix_txt = format_matrix(report)
            self.assertIn("API_KEY", matrix_txt)
            self.assertIn("EXTRA_VAR", matrix_txt)
            self.assertIn("UNDOCUMENTED", matrix_txt)

            out_file = root / "out" / "report.sarif"
            rc_sarif = main(["check", str(root), "--format", "sarif", "--out", str(out_file)])
            self.assertEqual(rc_sarif, 0)
            self.assertTrue(out_file.is_file())

            rc_strict = main(["check", str(root), "--strict"])
            self.assertEqual(rc_strict, 1)

            rc_matrix = main(["matrix", str(root), "--format", "json"])
            self.assertEqual(rc_matrix, 0)

            init_dir = root / "fresh"
            init_dir.mkdir()
            rc_init = main(["init", str(init_dir)])
            self.assertEqual(rc_init, 0)
            self.assertTrue((init_dir / ".envguardignore").is_file())
            self.assertTrue((init_dir / ".env.example").is_file())


if __name__ == "__main__":
    unittest.main()
