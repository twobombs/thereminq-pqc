"""Fixed-argv subprocess runner with timeouts, secret redaction, and JSONL audit log."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

_PEM_PRIVATE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
# WireGuard base64 keys are 44 chars ending with '=' (32 bytes base64-encoded).
_WG_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
_SECRET_FLAG_NAMES = {
    "--passphrase",
    "--token",
    "--password",
    "Authorization",
}


def sha3_256_hex(text: str) -> str:
    return hashlib.sha3_256(text.encode("utf-8", errors="replace")).hexdigest()


def redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Remove private keys, WireGuard base64 keys, and explicit secrets from text."""
    out = _PEM_PRIVATE_RE.sub("[REDACTED-PRIVATE-KEY]", text)
    out = _WG_KEY_RE.sub("[REDACTED-WG-KEY]", out)
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            out = out.replace(secret, "[REDACTED]")
    return out


def redact_argv(argv: Sequence[str], extra_secrets: Sequence[str] = ()) -> list[str]:
    """Return a copy of argv with secret flag values and inline secrets redacted."""
    redacted: list[str] = []
    mask_next = False
    for arg in argv:
        if mask_next:
            redacted.append("[REDACTED]")
            mask_next = False
            continue
        if arg in _SECRET_FLAG_NAMES:
            redacted.append(arg)
            mask_next = True
            continue
        if "=" in arg:
            k, v = arg.split("=", 1)
            if re.fullmatch(r"[-A-Za-z0-9_]+", k):
                if any(tok in k.upper() for tok in ("PASS", "TOKEN", "SECRET", "PRIVKEY")):
                    redacted.append(f"{k}=[REDACTED]")
                    continue
                redacted.append(f"{k}={redact_text(v, extra_secrets)}")
                continue
        redacted.append(redact_text(arg, extra_secrets))
    return redacted


@dataclass(frozen=True)
class RunResult:
    argv: tuple[str, ...]
    rc: int
    stdout: str
    stderr: str
    duration_s: float
    stdout_sha3_256: str
    stderr_sha3_256: str
    timed_out: bool = False


class CommandRunner:
    """Runs fixed argv commands via subprocess.run (never shell=True) and logs audit records."""

    def __init__(self, audit_file: Path | None = None) -> None:
        self._audit_file = audit_file
        self._lock = threading.Lock()
        self._secrets: set[str] = set()

    def register_secret(self, value: str) -> None:
        if value and len(value) >= 6:
            with self._lock:
                self._secrets.add(value)

    def _get_secrets(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._secrets)

    def run(
        self,
        argv: Sequence[str],
        *,
        step_id: str = "ad-hoc",
        timeout: float = 120.0,
        cwd: Path | str | None = None,
        env: Mapping[str, str] | None = None,
        record_audit: bool = True,
    ) -> RunResult:
        if not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a non-empty sequence of strings")

        cmd = list(argv)
        run_env = dict(os.environ)
        if env:
            run_env.update(env)

        t0 = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=str(cwd) if cwd is not None else None,
                env=run_env,
                check=False,
            )
            rc = int(proc.returncode)
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            stdout = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
            stderr = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
            if not stderr:
                stderr = f"command timed out after {timeout}s"
        except FileNotFoundError as exc:
            rc = 127
            stdout = ""
            stderr = str(exc)

        duration_s = round(time.monotonic() - t0, 3)
        secrets_snapshot = self._get_secrets()
        safe_stdout = redact_text(stdout, secrets_snapshot)
        safe_stderr = redact_text(stderr, secrets_snapshot)
        out_hash = sha3_256_hex(safe_stdout)
        err_hash = sha3_256_hex(safe_stderr)

        result = RunResult(
            argv=tuple(cmd),
            rc=rc,
            stdout=safe_stdout,
            stderr=safe_stderr,
            duration_s=duration_s,
            stdout_sha3_256=out_hash,
            stderr_sha3_256=err_hash,
            timed_out=timed_out,
        )

        if record_audit and self._audit_file is not None:
            self._append_audit(step_id, cmd, result, secrets_snapshot)

        return result

    def _append_audit(
        self,
        step_id: str,
        cmd: Sequence[str],
        result: RunResult,
        extra_secrets: Sequence[str],
    ) -> None:
        assert self._audit_file is not None
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "step_id": step_id,
            "argv": redact_argv(cmd, extra_secrets),
            "rc": result.rc,
            "duration_s": result.duration_s,
            "stdout_sha3_256": result.stdout_sha3_256,
            "stderr_sha3_256": result.stderr_sha3_256,
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            self._audit_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self._audit_file, "a", encoding="utf-8") as fh:
                fh.write(line)
