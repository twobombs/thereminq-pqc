"""Section 9: Offline UI & strict CSP verification."""

from __future__ import annotations

import http.client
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
from wfc2.server import C2ServerContext, create_http_server
from wfc2.state import StateStore
from wfc2.steps import StepEngine


class TestOfflineUI(unittest.TestCase):
    def test_no_external_urls_or_inline_scripts_in_static_assets(self) -> None:
        static_dir = C2_DIR / "static"
        for name in ("index.html", "style.css", "app.js"):
            text = (static_dir / name).read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"external URL found in {name}")
            if name == "index.html":
                self.assertNotRegex(text, r"<style\b", "inline <style> violates strict default-src 'self'")
                self.assertNotRegex(text, r"\sonclick=", "inline onclick violates strict default-src 'self'")
                # Every <script> tag must have a local src= and empty body
                for m in re.finditer(r"<script([^>]*)>(.*?)</script>", text, re.DOTALL | re.IGNORECASE):
                    self.assertIn("src=", m.group(1))
                    self.assertEqual(m.group(2).strip(), "")

    def test_server_serves_static_with_strict_csp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            runner = CommandRunner(paths.audit_file)
            state = StateStore(paths.state_file, paths.demo_env_file)
            engine = StepEngine(paths, runner, state)
            collector = TelemetryCollector(paths, runner, state)
            ctx = C2ServerContext(paths, engine, collector, token="b" * 64, enable_poller=False)
            httpd = create_http_server("127.0.0.1", 0, ctx)
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                for path, expected_ct in (
                    ("/", "text/html"),
                    ("/style.css", "text/css"),
                    ("/app.js", "application/javascript"),
                ):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", path)
                    resp = conn.getresponse()
                    body = resp.read()
                    conn.close()
                    self.assertEqual(resp.status, 200, f"GET {path} failed")
                    self.assertIn(expected_ct, resp.getheader("Content-Type", ""))
                    self.assertEqual(resp.getheader("Content-Security-Policy"), "default-src 'self'")
                    self.assertGreater(len(body), 50)
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
