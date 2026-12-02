"""Persistent C2 state store (runtime-demo/c2/state.json) and demo.env writer."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .runner import redact_text

MIN_PSK_SETTLE_S = 180


def validate_psk_settle(value: int) -> int:
    """Enforce R4: WF_PSK_SETTLE must stay at or above 180 s."""
    if value < MIN_PSK_SETTLE_S:
        raise ValueError(f"WF_PSK_SETTLE={value} refused: must be >= {MIN_PSK_SETTLE_S}s (R4)")
    return value


def _default_state() -> dict[str, Any]:
    return {
        "schema": 1,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gpu_mode": "vulkan",
        "render_gid": "",
        "psk_settle_s": MIN_PSK_SETTLE_S,
        "merlin_loaded": None,
        "image_ids": {},
        "fingerprints": {},
        "ceremony_verified": False,
        "node_a_pqsk_sha3": "",
        "node_b_pqsk_sha3": "",
        "model": {},
        "last_dark_scan": {},
        "last_probe": {},
        "steps": {},
    }


class StateStore:
    """Thread-safe atomic JSON state store."""

    def __init__(self, state_file: Path, demo_env_file: Path | None = None) -> None:
        self._path = state_file
        self._env_path = demo_env_file
        self._lock = threading.Lock()
        self._data: dict[str, Any] = _default_state()
        self.load()

    def load(self) -> dict[str, Any]:
        with self._lock:
            if self._path.is_file():
                try:
                    loaded = json.loads(self._path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        base = _default_state()
                        base.update(loaded)
                        self._data = base
                except (ValueError, OSError):
                    pass
            return json.loads(json.dumps(self._data))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._data))

    def _save_locked(self) -> None:
        self._data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".json.tmp")
        payload = json.dumps(self._data, indent=2, sort_keys=True) + "\n"
        tmp.write_text(redact_text(payload), encoding="utf-8")
        os.replace(tmp, self._path)

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            if key == "psk_settle_s":
                value = validate_psk_settle(int(value))
            self._data[key] = value
            self._save_locked()

    def update_step(
        self,
        step_id: str,
        *,
        state: str,
        duration_s: float = 0.0,
        evidence: str = "",
        kept: bool = False,
        detail: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            steps = self._data.setdefault("steps", {})
            steps[step_id] = {
                "state": state,
                "duration_s": round(duration_s, 3),
                "evidence": redact_text(evidence)[:2000],
                "kept": kept,
                "detail": detail or {},
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            self._save_locked()

    def write_demo_env(self, *, cpu_only: bool = False) -> Path | None:
        if self._env_path is None:
            return None
        with self._lock:
            psk_settle = validate_psk_settle(int(self._data.get("psk_settle_s", MIN_PSK_SETTLE_S)))
            gpu_mode = "cpu" if cpu_only else self._data.get("gpu_mode", "vulkan")
            render_gid = str(self._data.get("render_gid") or ("0" if gpu_mode == "cpu" else ""))
            gpu_layers = "0" if gpu_mode == "cpu" else "999"
            node_a_sha3 = str(self._data.get("node_a_pqsk_sha3") or "")
            lines = [
                f"RENDER_GID={render_gid}",
                f"WF_GPU_LAYERS={gpu_layers}",
                f"NODE_A_PQSK_SHA3={node_a_sha3}",
                f"WF_PSK_SETTLE={psk_settle}",
            ]
            self._env_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._env_path.with_suffix(".env.tmp")
            tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.replace(tmp, self._env_path)
            return self._env_path
