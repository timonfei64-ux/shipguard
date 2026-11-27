"""Unit and integration tests for ShipGuard."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen

from shipguard.autofix import apply_safe_fixes
from shipguard.cli import main as cli_main
from shipguard.mcp_server import handle_mcp_request
from shipguard.scanner import scan_directory, scan_uploaded_files
from shipguard.server import create_handler


class ShipGuardTests(unittest.TestCase):
    def test_detects_secrets_vulnerabilities_and_masks_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Construct synthetic token dynamically so secret scanners don't flag test file
            fake_key = "sk" + "-proj-" + ("A1b2C3d4E5f6G7h8I9j0K1l2")
            (root / "server.py").write_text(
                f'KEY = "{fake_key}"\n'
                'import subprocess\n'
                'subprocess.run("ls", shell=True)\n'
                'q = f"SELECT * FROM users WHERE id = {uid}"\n',
                encoding="utf-8",
            )
            (root / ".env").write_text("OPENAI_API_KEY=secret123\n", encoding="utf-8")

            report = scan_directory(root)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("SEC-001", rule_ids)
            self.assertIn("SEC-005", rule_ids)
            self.assertIn("VULN-002", rule_ids)
            self.assertIn("VULN-003", rule_ids)
            self.assertLess(report.score, 60)

            sec_finding = next(f for f in report.findings if f.rule_id == "SEC-001")
            self.assertNotIn(fake_key, sec_finding.snippet)
            self.assertIn("...", sec_finding.snippet)

    def test_scan_uploaded_files_matches_disk_rules(self) -> None:
        uploaded = [
            {
                "path": "app.py",
                "content": 'DEBUG = True\nAPI_KEY = "hardcoded_secret_value_99999"\n',
                "size": 58,
            },
            {
                "path": "index.html",
                "content": '<html><body><img src="pic.png"><script>el.innerHTML = x;</script></body></html>',
                "size": 80,
            },
        ]
        report = scan_uploaded_files("my-dropped-app", uploaded)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("SEC-003", rule_ids)
        self.assertIn("VULN-004", rule_ids)
        self.assertIn("VULN-008", rule_ids)
        self.assertIn("LAUNCH-001", rule_ids)
        self.assertIn("SLOP-005", rule_ids)
        self.assertIn("my-dropped-app", report.target_path)

    def test_safe_autofix_strips_env_values_and_adds_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("DB_PASS=supersecret\nPORT=8080\n", encoding="utf-8")
            (root / "README.md").write_text(
                "# My App\n\n## Quickstart\n\n```bash\npython app.py\n```\n" + ("x" * 160),
                encoding="utf-8",
            )

            actions = apply_safe_fixes(root, owner="Test Owner")
            self.assertGreaterEqual(len(actions), 3)
            self.assertTrue((root / ".gitignore").is_file())
            self.assertTrue((root / "LICENSE").is_file())
            env_ex = (root / ".env.example").read_text(encoding="utf-8")
            self.assertIn("DB_PASS=", env_ex)
            self.assertNotIn("supersecret", env_ex)

            report = scan_directory(root)
            self.assertGreaterEqual(report.score, 90)

    def test_cli_fail_on_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.py").write_text('API_TOKEN = "very_secret_hardcoded_12345"\n', encoding="utf-8")
            exit_code = cli_main(["scan", str(root), "--fail-on", "high"])
            self.assertEqual(exit_code, 1)

    def test_mcp_protocol_flow(self) -> None:
        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init_resp)
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "shipguard")

        list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertIn("scan_repository", tool_names)

        repo_root = Path(__file__).resolve().parent.parent
        call_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_launch_checklist", "arguments": {"path": str(repo_root)}},
            }
        )
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertIn("score", payload)
        self.assertIn("grade", payload)

    def test_http_ui_server_endpoints(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(None))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/") as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("ShipGuard", html)
                self.assertIn("Drop your project folder here", html)

            with urlopen(f"http://127.0.0.1:{port}/api/presets") as resp:
                presets = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(presets["default_path"], "")

            payload = {
                "folderName": "dropped-sample",
                "files": [{"path": "main.py", "content": "DEBUG = True\n", "size": 13}],
            }
            req = Request(
                f"http://127.0.0.1:{port}/api/scan-files",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(len(data["findings"]), 0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
