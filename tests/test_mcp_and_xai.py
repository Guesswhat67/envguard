"""Tests for xAI/Grok secret detection and stdio MCP server."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from envguard.mcp_server import handle_message, serve_mcp
from envguard.scanner import scan_file


class XaiAndMcpTests(unittest.TestCase):
    def test_detects_xai_grok_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "client.py"
            fake_key = "xai-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
            target.write_text(f'XAI_API_KEY = "{fake_key}"\n', encoding="utf-8")

            findings = scan_file(target, Path(tmp))
            rules = {f.rule for f in findings}
            self.assertIn("secret.xai_api_key", rules)

    def test_mcp_initialize_list_and_tool_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('import os\nos.environ["XAI_API_KEY"]\n', encoding="utf-8")
            (root / ".env.example").write_text("", encoding="utf-8")

            init_resp = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertIsNotNone(init_resp)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "envguard")

            list_resp = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tool_names = {t["name"] for t in list_resp["result"]["tools"]}
            self.assertEqual(tool_names, {"envguard_check", "envguard_matrix", "envguard_sync_example"})

            check_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "envguard_check", "arguments": {"path": str(root)}},
                }
            )
            check_data = json.loads(check_resp["result"]["content"][0]["text"])
            self.assertEqual(check_data["summary"]["warnings"], 1)
            self.assertFalse(check_data["blocking"])

            sync_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "envguard_sync_example",
                        "arguments": {"path": str(root), "dry_run": False},
                    },
                }
            )
            sync_data = json.loads(sync_resp["result"]["content"][0]["text"])
            self.assertEqual(sync_data["added_keys"], ["XAI_API_KEY"])
            self.assertIn("XAI_API_KEY=", (root / ".env.example").read_text(encoding="utf-8"))

    def test_mcp_stdio_loop(self) -> None:
        stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
            + "\n"
        )
        stdout = io.StringIO()
        code = serve_mcp(stdin=stdin, stdout=stdout)
        self.assertEqual(code, 0)
        lines = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["id"], 10)
        self.assertEqual(lines[0]["result"], {})


if __name__ == "__main__":
    unittest.main()
