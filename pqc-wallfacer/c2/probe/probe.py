#!/usr/bin/env python3
"""Wallfacer C2 stdlib TCP/HTTP probe (runs inside wallfacer/c2-probe as user wf)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import socket
import sys
import time
import urllib.error
import urllib.request
from typing import Any


def compute_digest(obj: Any) -> str:
    """Match gatekeeper.digest(): sha384(json.dumps(obj, sort_keys=True))[:24]."""
    return hashlib.sha384(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:24]


def _extract_tokens_per_second(parsed: Any) -> float | None:
    if not isinstance(parsed, dict):
        return None
    timings = parsed.get("timings")
    if isinstance(timings, dict):
        tps = timings.get("predicted_per_second")
        if isinstance(tps, (int, float)):
            return round(float(tps), 2)
        n_pred = timings.get("predicted_n")
        ms = timings.get("predicted_ms")
        if isinstance(n_pred, (int, float)) and isinstance(ms, (int, float)) and ms > 0:
            return round(float(n_pred) / (float(ms) / 1000.0), 2)
    return None


def _extract_chat_content(parsed: Any) -> str | None:
    if not isinstance(parsed, dict):
        return None
    choices = parsed.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            msg = first.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                return msg["content"]
    return None


def cmd_tcp(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    result: dict[str, Any] = {
        "ok": False,
        "status": "error",
        "host": args.host,
        "port": args.port,
        "timeout_s": args.timeout,
    }
    try:
        with socket.create_connection((args.host, args.port), timeout=args.timeout):
            result["ok"] = True
            result["status"] = "connected"
    except TimeoutError:
        result["status"] = "timeout"
        result["error"] = "timed out"
    except ConnectionRefusedError as exc:
        result["status"] = "refused"
        result["error"] = str(exc)
    except OSError as exc:
        result["status"] = "error"
        result["error"] = str(exc)
    result["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
    sys.stdout.write(json.dumps(result) + "\n")
    return 0 if result["ok"] else 1


def _http_request(
    url: str,
    method: str,
    payload: Any | None,
    timeout: float,
) -> tuple[int, dict[str, Any]]:
    headers: dict[str, str] = {}
    raw_req = b""
    req_digest: str | None = None
    if payload is not None:
        raw_req = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        req_digest = compute_digest(payload)

    req = urllib.request.Request(url, data=raw_req if payload is not None else None, headers=headers, method=method)
    t0 = time.monotonic()
    status = 0
    raw_resp = b""
    err_str: str | None = None
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            raw_resp = resp.read()
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        raw_resp = exc.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        err_str = repr(exc)
    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)

    body_text = raw_resp.decode("utf-8", errors="replace")
    parsed: Any = None
    try:
        parsed = json.loads(body_text) if body_text else None
    except ValueError:
        parsed = None

    out: dict[str, Any] = {
        "ok": err_str is None and 200 <= status < 300,
        "url": url,
        "method": method,
        "status": status,
        "latency_ms": latency_ms,
        "request_bytes": len(raw_req),
        "response_bytes": len(raw_resp),
    }
    if req_digest is not None:
        out["digest"] = req_digest
    if err_str is not None:
        out["error"] = err_str
    if parsed is not None:
        out["json"] = parsed
        tps = _extract_tokens_per_second(parsed)
        if tps is not None:
            out["tokens_per_second"] = tps
        content = _extract_chat_content(parsed)
        if content is not None:
            out["content"] = content
    elif body_text:
        out["body"] = body_text[:4096]

    rc = 0 if err_str is None else 1
    return rc, out


def cmd_http_get(args: argparse.Namespace) -> int:
    rc, out = _http_request(args.url, "GET", None, args.timeout)
    sys.stdout.write(json.dumps(out) + "\n")
    return rc


def cmd_http_post(args: argparse.Namespace) -> int:
    try:
        payload = json.loads(args.data)
    except ValueError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": f"invalid JSON: {exc}"}) + "\n")
        return 2
    rc, out = _http_request(args.url, "POST", payload, args.timeout)
    sys.stdout.write(json.dumps(out) + "\n")
    return rc


def _generate_random_b64(length: int = 256) -> str:
    """Generate a high-entropy Base64 string guaranteed to have upper, lower, and digits."""
    for _ in range(32):
        raw = base64.b64encode(secrets.token_bytes((length * 3) // 4 + 3)).decode("ascii")[:length]
        if any(c.isdigit() for c in raw) and any(c.isupper() for c in raw) and any(c.islower() for c in raw):
            return raw
    return "Ab3" + base64.b64encode(secrets.token_bytes((length * 3) // 4 + 3)).decode("ascii")[: length - 3]


def cmd_firewall_test(args: argparse.Namespace) -> int:
    payload = {
        "messages": [{"role": "user", "content": _generate_random_b64(256)}],
        "max_tokens": 8,
        "temperature": 0,
    }
    rc, out = _http_request(args.url, "POST", payload, args.timeout)
    sys.stdout.write(json.dumps(out) + "\n")
    return rc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Wallfacer C2 stdlib TCP/HTTP probe")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tcp = sub.add_parser("tcp", help="TCP connect probe")
    p_tcp.add_argument("host")
    p_tcp.add_argument("port", type=int)
    p_tcp.add_argument("--timeout", type=float, default=3.0)
    p_tcp.set_defaults(func=cmd_tcp)

    p_get = sub.add_parser("http-get", help="HTTP GET probe")
    p_get.add_argument("url")
    p_get.add_argument("--timeout", type=float, default=10.0)
    p_get.set_defaults(func=cmd_http_get)

    p_post = sub.add_parser("http-post", help="HTTP POST JSON probe")
    p_post.add_argument("url")
    p_post.add_argument("--data", required=True, help="JSON body string")
    p_post.add_argument("--timeout", type=float, default=120.0)
    p_post.set_defaults(func=cmd_http_post)

    p_fw = sub.add_parser("firewall-test", help="POST 256 random Base64 chars to trigger firewall")
    p_fw.add_argument("url")
    p_fw.add_argument("--timeout", type=float, default=15.0)
    p_fw.set_defaults(func=cmd_firewall_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
