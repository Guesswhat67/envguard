"""Tests for Grok explain advisor and MCP client auto-setup."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from envguard.grok_explain import build_redacted_prompt, explain_findings
from envguard.mcp_setup import setup_mcp_configs
from envguard.models import AuditReport, Finding, Severity


class GrokExplainAndSetupTests(unittest.TestCase):
    def test_redacted_prompt_excludes_raw_secret_and_calls_xai(self) -> None:
        raw_secret = "xai-" + "SecretValueShouldNeverBeSentToApi1234567890"
        finding = Finding(
            rule="secret.xai_api_key",
            severity=Severity.ERROR,
            file="app.py",
            line=3,
            message="Potential xAI / Grok API Key detected",
            hint="Rotate key immediately.",
        )
        report = AuditReport(
            root=".",
            files_scanned=1,
            env_files_checked=[],
            code_refs_found=1,
            findings=[finding],
        )

        prompt = build_redacted_prompt(report)
        self.assertIn("secret.xai_api_key", prompt)
        self.assertNotIn(raw_secret, prompt)

        fake_resp = json.dumps({"choices": [{"message": {"content": "1. Rotate XAI_API_KEY."}}]}).encode("utf-8")

        class _DummyHTTPResponse:
            def __enter__(self) -> _DummyHTTPResponse:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return fake_resp

        with patch("urllib.request.urlopen", return_value=_DummyHTTPResponse()) as mock_open:
            advice = explain_findings(report, api_key="xai-" + "test-key-for-unit-test-only-123456789012")
            self.assertEqual(advice, "1. Rotate XAI_API_KEY.")
            req = mock_open.call_args[0][0]
            self.assertEqual(req.full_url, "https://api.x.ai/v1/chat/completions")

    def test_setup_mcp_merges_existing_and_supports_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            grok_cfg = home / ".grok" / "mcp.json"
            grok_cfg.parent.mkdir(parents=True, exist_ok=True)
            grok_cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "echo"}}}), encoding="utf-8")

            dry = setup_mcp_configs(client="grok", dry_run=True, home=home)
            self.assertEqual(dry[0][1], "would update")
            self.assertNotIn("envguard", json.loads(grok_cfg.read_text(encoding="utf-8"))["mcpServers"])

            applied = setup_mcp_configs(client="grok", use_uvx=True, dry_run=False, home=home)
            self.assertEqual(applied[0][1], "updated")
            merged = json.loads(grok_cfg.read_text(encoding="utf-8"))
            self.assertIn("other", merged["mcpServers"])
            self.assertEqual(merged["mcpServers"]["envguard"], {"command": "uvx", "args": ["envguard", "mcp"]})


if __name__ == "__main__":
    unittest.main()
