"""Section 9: Security tests (AST no-shell scan, allowlist/auth/confirm, bind guard, secret leak, doc style)."""

from __future__ import annotations

import ast
import http.client
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

C2_DIR = Path(__file__).resolve().parent.parent
if str(C2_DIR) not in sys.path:
    sys.path.insert(0, str(C2_DIR))

from wfc2.collectors import TelemetryCollector
from wfc2.paths import C2Paths
from wfc2.runner import CommandRunner
from wfc2.server import ACTION_ALLOWLIST, C2ServerContext, create_http_server, validate_bind_address
from wfc2.state import StateStore
from wfc2.steps import StepEngine

_WG_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")


class TestSecurity(unittest.TestCase):
    def test_ast_no_shell_in_c2(self) -> None:
        """AST scan of c2/: no shell=True, no os.system, no os.popen."""
        for py_file in sorted(C2_DIR.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    # Check shell=True keyword
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True found in {py_file}:{node.lineno}")
                    # Check os.system / os.popen
                    if isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen"):
                        if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                            self.fail(f"os.{node.func.attr} found in {py_file}:{node.lineno}")

    def test_bind_non_loopback_refused_without_i_know(self) -> None:
        self.assertEqual(validate_bind_address("127.0.0.1", False), "127.0.0.1")
        with self.assertRaises(ValueError):
            validate_bind_address("0.0.0.0", False)
        with self.assertRaises(ValueError):
            validate_bind_address("192.168.1.5", False)
        self.assertEqual(validate_bind_address("0.0.0.0", True), "0.0.0.0")

    def test_server_auth_allowlist_and_confirm_nonce(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            runner = CommandRunner(paths.audit_file)
            state = StateStore(paths.state_file, paths.demo_env_file)
            engine = StepEngine(paths, runner, state)
            collector = TelemetryCollector(paths, runner, state)
            ctx = C2ServerContext(paths, engine, collector, token="a" * 64, enable_poller=False)
            # Replace trigger_action so we don't spawn real docker commands in this unit test
            triggered: list[str] = []
            ctx.trigger_action = lambda name: (triggered.append(name) or True, f"mock started {name}")  # type: ignore[method-assign]

            httpd = create_http_server("127.0.0.1", 0, ctx)
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                def req(method: str, path: str, headers: dict[str, str] | None = None, body: str = "") -> tuple[int, dict]:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(method, path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    raw = resp.read().decode("utf-8")
                    conn.close()
                    return resp.status, json.loads(raw)

                auth = {"Authorization": f"Bearer {ctx.token}", "Content-Type": "application/json"}

                # Missing token -> 401
                code, _ = req("POST", "/api/action/preflight")
                self.assertEqual(code, 401)
                code, _ = req("GET", "/api/snapshot")
                self.assertEqual(code, 401)

                # Unknown action -> 404
                code, _ = req("POST", "/api/action/rm-rf-everything", headers=auth)
                self.assertEqual(code, 404)

                # Allowed non-confirm action -> 202
                code, data = req("POST", "/api/action/preflight", headers=auth)
                self.assertEqual(code, 202)
                self.assertTrue(data["accepted"])
                self.assertIn("preflight", triggered)

                # Confirm actions without nonce -> 409 with nonce, then with nonce -> 202
                for act in ("down", "wipe", "rollback-test", "stale-test"):
                    self.assertTrue(ACTION_ALLOWLIST[act]["confirm"])
                    code1, d1 = req("POST", f"/api/action/{act}", headers=auth, body="{}")
                    self.assertEqual(code1, 409, f"{act} should require confirm")
                    self.assertTrue(d1.get("confirm_required"))
                    nonce = d1["confirm_nonce"]
                    code2, d2 = req("POST", f"/api/action/{act}", headers=auth, body=json.dumps({"confirm_nonce": nonce}))
                    self.assertEqual(code2, 202, f"{act} with valid nonce should be accepted")
                    self.assertTrue(d2["accepted"])
                    # Reusing single-use nonce -> 409 again
                    code3, _ = req("POST", f"/api/action/{act}", headers=auth, body=json.dumps({"confirm_nonce": nonce}))
                    self.assertEqual(code3, 409)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_secret_leak_redaction_across_audit_state_and_snapshot(self) -> None:
        fake_wg_key = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg="
        fake_pass = "SuperSecretDemoPassphrase99!"
        fake_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----"

        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            runner = CommandRunner(paths.audit_file)
            runner.register_secret(fake_pass)
            state = StateStore(paths.state_file, paths.demo_env_file)

            # Run a benign python command that prints simulated secret-like strings
            runner.run(
                [sys.executable, "-c", f"print({fake_wg_key!r}); print({fake_pass!r}); print({fake_pem!r})"],
                step_id="SEC.1",
            )
            state.update_step("SEC.1", state="pass", evidence=f"seen {fake_wg_key} and {fake_pem}")

            col = TelemetryCollector(paths, runner, state)
            snap_text = json.dumps(col.latest())
            audit_text = paths.audit_file.read_text(encoding="utf-8")
            state_text = paths.state_file.read_text(encoding="utf-8")

            for label, blob in (("audit.jsonl", audit_text), ("state.json", state_text), ("snapshot", snap_text)):
                self.assertIsNone(_WG_KEY_RE.search(blob), f"44-char WG key leaked in {label}")
                self.assertNotIn("PRIVATE KEY", blob, f"PRIVATE KEY leaked in {label}")
                self.assertNotIn(fake_pass, blob, f"passphrase leaked in {label}")
                self.assertLess(len(blob), 13608 * 4, f"unexpected huge secret blob in {label}")

    def test_no_em_dashes_in_c2_docs(self) -> None:
        """Section 9 Style: grep c2/ docs -> no em-dashes."""
        for md in sorted(C2_DIR.rglob("*.md")):
            text = md.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em-dash found in {md}")


if __name__ == "__main__":
    unittest.main()
