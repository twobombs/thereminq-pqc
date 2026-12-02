"""Stdlib ThreadingHTTPServer for Wallfacer C2: static UI, SSE /events, and allowlisted POST /api/action/<name>."""

from __future__ import annotations

import hmac
import json
import queue
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .collectors import TelemetryCollector
from .paths import C2Paths
from .steps import StepEngine

# Fixed allowlist of action names -> (phase/step selector, confirm_required)
ACTION_ALLOWLIST: dict[str, dict[str, Any]] = {
    "preflight": {"phases": ("P0",), "confirm": False},
    "setup": {"phases": ("P1", "P2", "P3", "P4", "P5", "P6"), "confirm": False},
    "up": {"phases": ("P7", "P8", "P9"), "confirm": False},
    "probe": {"phases": ("P10",), "confirm": False},
    "fail-closed": {"steps": ["P11.1", "P11.2", "P11.3", "P11.4", "P11.5", "P11.6"], "confirm": False},
    "tamper-tests": {"steps": ["P11.4", "P11.5", "P11.6"], "confirm": False},
    "rollback-test": {"steps": ["P11.7"], "confirm": True},
    "stale-test": {"steps": ["P11.8"], "confirm": True},
    "down": {"steps": ["P12.1"], "confirm": True},
    "down-volumes": {"steps": ["P12.1", "P12.2"], "confirm": True},
    "wipe": {"steps": ["P12.1", "P12.2", "P12.3"], "confirm": True},
}

STATIC_MIME: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}


def validate_bind_address(bind: str, i_know: bool) -> str:
    """Enforce loopback-only bind unless --i-know is explicitly provided."""
    if bind != "127.0.0.1" and not i_know:
        raise ValueError(
            f"Refusing to bind non-loopback address '{bind}' without --i-know "
            "(C2 has Docker socket access; keep on 127.0.0.1)"
        )
    return bind


class C2ServerContext:
    """Shared state for the C2 HTTP server, SSE hub, action worker, and confirm nonces."""

    def __init__(
        self,
        paths: C2Paths,
        engine: StepEngine,
        collector: TelemetryCollector,
        *,
        token: str | None = None,
        poll_interval_s: float = 2.0,
        enable_poller: bool = True,
    ) -> None:
        self.paths = paths
        self.engine = engine
        self.collector = collector
        self.token = token or secrets.token_hex(32)
        self.engine.runner.register_secret(self.token)
        self.poll_interval_s = poll_interval_s
        self._enable_poller = enable_poller

        self._lock = threading.Lock()
        self._nonces: dict[str, tuple[str, float]] = {}  # nonce -> (action, expires_at)
        self._subscribers: list[queue.Queue[str]] = []
        self._active_action: str | None = None
        self._stop_event = threading.Event()
        self._poller_thread: threading.Thread | None = None

    def start_background(self) -> None:
        if not self._enable_poller:
            return
        self._poller_thread = threading.Thread(target=self._poll_loop, name="wf-c2-poller", daemon=True)
        self._poller_thread.start()

    def stop_background(self) -> None:
        self._stop_event.set()
        if self._poller_thread is not None:
            self._poller_thread.join(timeout=3.0)

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                snap = self.collector.poll_once()
                self.broadcast(self._decorate_snapshot(snap))
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_s)

    def _decorate_snapshot(self, snap: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            active = self._active_action
        return {
            **snap,
            "active_action": active,
            "step_defs": self.engine.list_metadata(),
        }

    def current_snapshot(self) -> dict[str, Any]:
        return self._decorate_snapshot(self.collector.latest())

    def broadcast(self, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            dead: list[queue.Queue[str]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(encoded)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.remove(q)

    def notify_step_update(self, _step_id: str, _data: dict[str, Any]) -> None:
        self.broadcast(self.current_snapshot())

    def subscribe(self) -> queue.Queue[str]:
        q: queue.Queue[str] = queue.Queue(maxsize=32)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[str]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def check_token(self, candidate: str | None) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate, self.token)

    def issue_confirm_nonce(self, action: str) -> str:
        nonce = secrets.token_hex(16)
        now = time.monotonic()
        with self._lock:
            # Prune expired nonces
            expired = [k for k, (_, exp) in self._nonces.items() if exp < now]
            for k in expired:
                del self._nonces[k]
            self._nonces[nonce] = (action, now + 60.0)
        return nonce

    def consume_confirm_nonce(self, action: str, nonce: str | None) -> bool:
        if not nonce:
            return False
        now = time.monotonic()
        with self._lock:
            entry = self._nonces.get(nonce)
            if entry is None:
                return False
            expected_action, exp = entry
            if expected_action != action or exp < now:
                return False
            del self._nonces[nonce]
            return True

    def resolve_action_steps(self, action: str) -> list[str]:
        spec = ACTION_ALLOWLIST[action]
        if "steps" in spec:
            return list(spec["steps"])
        return self.engine.step_ids_for_phases(spec["phases"], include_confirm=spec["confirm"])

    def trigger_action(self, action: str) -> tuple[bool, str]:
        with self._lock:
            if self._active_action is not None:
                return False, f"action '{self._active_action}' is already running"
            self._active_action = action

        step_ids = self.resolve_action_steps(action)

        def _worker() -> None:
            try:
                self.engine.run_steps(step_ids, stop_on_fail=True)
            finally:
                with self._lock:
                    self._active_action = None
                self.broadcast(self.current_snapshot())

        t = threading.Thread(target=_worker, name=f"wf-c2-act-{action}", daemon=True)
        t.start()
        return True, f"started {action} ({len(step_ids)} steps)"


def _make_handler(ctx: C2ServerContext) -> type[BaseHTTPRequestHandler]:
    static_dir = ctx.paths.static_dir.resolve()

    class C2Handler(BaseHTTPRequestHandler):
        server_version = "wallfacer-c2"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _security_headers(self) -> None:
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self._security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _bearer_token(self) -> str | None:
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                return auth[7:].strip()
            return None

        def _serve_static(self, rel_path: str) -> None:
            name = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
            if "/" in name or "\\" in name or ".." in name:
                self._send_json(404, {"error": "not_found"})
                return
            target = (static_dir / name).resolve()
            if target.parent != static_dir or not target.is_file():
                self._send_json(404, {"error": "not_found"})
                return
            mime = STATIC_MIME.get(target.suffix, "application/octet-stream")
            data = target.read_bytes()
            self.send_response(200)
            self._security_headers()
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path in ("/", "/index.html", "/style.css", "/app.js"):
                self._serve_static(path)
                return

            if path == "/api/snapshot":
                if not ctx.check_token(self._bearer_token()):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(200, ctx.current_snapshot())
                return

            if path == "/events":
                qs = urllib.parse.parse_qs(parsed.query)
                token = (qs.get("token") or [None])[0] or self._bearer_token()
                if not ctx.check_token(token):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self.send_response(200)
                self._security_headers()
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = ctx.subscribe()
                try:
                    initial = json.dumps(ctx.current_snapshot(), ensure_ascii=False)
                    self.wfile.write(f"data: {initial}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            msg = q.get(timeout=15.0)
                            self.wfile.write(f"data: {msg}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    ctx.unsubscribe(q)
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if not path.startswith("/api/action/"):
                self._send_json(404, {"error": "not_found"})
                return

            if not ctx.check_token(self._bearer_token()):
                self._send_json(401, {"error": "unauthorized"})
                return

            action = path[len("/api/action/"):]
            if action not in ACTION_ALLOWLIST:
                self._send_json(404, {"error": "unknown_action", "action": action})
                return

            length = int(self.headers.get("Content-Length") or 0)
            body: dict[str, Any] = {}
            if 0 < length <= 16384:
                try:
                    raw = self.rfile.read(length)
                    parsed_body = json.loads(raw.decode("utf-8"))
                    if isinstance(parsed_body, dict):
                        body = parsed_body
                except (ValueError, UnicodeDecodeError):
                    self._send_json(400, {"error": "invalid_json"})
                    return

            if ACTION_ALLOWLIST[action]["confirm"]:
                nonce = body.get("confirm_nonce")
                if not isinstance(nonce, str) or not ctx.consume_confirm_nonce(action, nonce):
                    new_nonce = ctx.issue_confirm_nonce(action)
                    self._send_json(
                        409,
                        {
                            "confirm_required": True,
                            "action": action,
                            "confirm_nonce": new_nonce,
                            "expires_in": 60,
                        },
                    )
                    return

            started, msg = ctx.trigger_action(action)
            if not started:
                self._send_json(409, {"error": "busy", "detail": msg})
                return
            self._send_json(202, {"accepted": True, "action": action, "detail": msg})

    return C2Handler


def create_http_server(
    bind: str,
    port: int,
    ctx: C2ServerContext,
    *,
    i_know: bool = False,
) -> ThreadingHTTPServer:
    validate_bind_address(bind, i_know)
    if bind != "127.0.0.1":
        sys.stderr.write(
            f"\033[1;31mWARNING: Binding Wallfacer C2 to non-loopback address {bind}:{port} (--i-know)\033[0m\n"
        )
        sys.stderr.flush()
    handler_cls = _make_handler(ctx)
    return ThreadingHTTPServer((bind, port), handler_cls)
