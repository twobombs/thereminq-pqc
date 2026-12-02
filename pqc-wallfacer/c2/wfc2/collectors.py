"""Telemetry parsers and live collectors for Perimeter, Tunnel, Data IO, Provenance, and Event Log."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .paths import C2Paths
from .runner import CommandRunner, redact_text
from .state import MIN_PSK_SETTLE_S, StateStore

# Runs inside the gateway container so raw PSK material never leaves the container.
# Also hashes column 1 (WireGuard peer public key) to 12 hex chars so no 44-char WG key crosses to host.
CONTAINER_PSK_HASH_CMD = (
    "wg show rosenpass0 preshared-keys 2>/dev/null | "
    "while read -r peer psk; do "
    "[ -n \"$peer\" ] || continue; "
    "pid=$(printf '%s' \"$peer\" | sha256sum | cut -c1-12); "
    "if [ -n \"$psk\" ] && [ \"$psk\" != \"(none)\" ]; then "
    "h=$(printf '%s' \"$psk\" | sha256sum | cut -c1-16); "
    "printf '%s present %s\\n' \"$pid\" \"$h\"; "
    "else "
    "printf '%s none -\\n' \"$pid\"; "
    "fi; "
    "done"
)

_WG_KEY_EXACT_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_BUNDLE_RE = re.compile(r"bundle serial=(\d+)\s+peers=(\d+)")
_PQSK_VERIFIED_RE = re.compile(r"PQC private key verified \(relay=([A-Za-z0-9_-]+),\s*SHA3-256=([0-9A-Fa-f]+)")
_PQSK_LOADED_RE = re.compile(r"PQC private key loaded \(relay=([A-Za-z0-9_-]+)\)")
_HOLDDOWN_ON_RE = re.compile(r"holddown ON \(([^)]*)\)")
_HOLDDOWN_OFF_RE = re.compile(r"holddown OFF \(([^)]*)\)")
_INFERENCE_VERIFIED_RE = re.compile(
    r"inference: verified in (\d+)ms \(policy=([^)]+)\); serving (\S+)\s*\(([^)]*)\)"
)
_MANIFEST_GGUF_RE = re.compile(r"^file=([^\s]+\.gguf)\s+(\d+)\s+([0-9A-Fa-f]{64})\s+([0-9A-Fa-f]{128})$")
_COMPOSE_LOG_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*\|\s*(\d{4}-\d{2}-\d{2}T\S+)\s+(.*)$")


def short_peer_id(raw_peer: str) -> str:
    """Map a 44-char WireGuard peer public key to a safe 12-hex identifier."""
    token = raw_peer.strip()
    if _WG_KEY_EXACT_RE.match(token):
        return hashlib.sha256(token.encode("ascii")).hexdigest()[:12]
    return token[:16]


def parse_container_inspect(text: str) -> dict[str, Any]:
    parts = text.strip().split()
    if len(parts) >= 2:
        try:
            restarts = int(parts[1])
        except ValueError:
            restarts = 0
        out: dict[str, Any] = {"status": parts[0], "restart_count": restarts}
        if len(parts) >= 3:
            out["started_at"] = parts[2]
        return out
    if len(parts) == 1:
        return {"status": parts[0], "restart_count": 0}
    return {"status": "absent", "restart_count": 0}


_DOCKER_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)


def _parse_docker_ts(raw: str) -> datetime | None:
    """Parse Docker RFC3339 timestamps with variable fractional second precision."""
    m = _DOCKER_TS_RE.match(raw.strip())
    if not m:
        return None
    base, frac, tz = m.group(1), m.group(2) or "", m.group(3)
    if tz == "Z":
        tz = "+00:00"
    micro = (frac + "000000")[:6]
    try:
        return datetime.fromisoformat(f"{base}.{micro}{tz}")
    except ValueError:
        return None


def is_door_stale(node_a_info: dict[str, Any], door_a_info: dict[str, Any]) -> bool:
    """Finding 5 & Item c: door-a shares node-a netns; compare parsed datetimes to detect stale netns."""
    if node_a_info.get("status") != "running":
        return False
    if door_a_info.get("status") != "running":
        return True
    na_dt = _parse_docker_ts(str(node_a_info.get("started_at") or ""))
    da_dt = _parse_docker_ts(str(door_a_info.get("started_at") or ""))
    if na_dt is not None and da_dt is not None:
        return na_dt > da_dt
    return False


def parse_wg_handshakes(text: str, *, now: float | None = None) -> list[dict[str, Any]]:
    now_ts = time.time() if now is None else float(now)
    peers: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        peer_id = short_peer_id(parts[0])
        try:
            ts = int(parts[1])
        except ValueError:
            ts = 0
        age_s = max(0, int(now_ts - ts)) if ts > 0 else None
        peers.append({"peer": peer_id, "handshake_ts": ts, "age_s": age_s})
    return peers


def parse_wg_psk_hashes(text: str) -> list[dict[str, Any]]:
    """Parse output of CONTAINER_PSK_HASH_CMD: '<peer_id> present <16hex>' or '<peer_id> none -'."""
    peers: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        peer_id = short_peer_id(parts[0])
        present = parts[1].lower() == "present"
        psk_hash = parts[2] if present and parts[2] != "-" else None
        peers.append({"peer": peer_id, "psk_present": present, "psk_hash": psk_hash})
    return peers


def parse_wg_transfer(text: str) -> list[dict[str, Any]]:
    peers: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        peer_id = short_peer_id(parts[0])
        try:
            rx_bytes = int(parts[1])
            tx_bytes = int(parts[2])
        except ValueError:
            continue
        peers.append({"peer": peer_id, "rx_bytes": rx_bytes, "tx_bytes": tx_bytes})
    return peers


def parse_nft_holddown(text: str) -> dict[str, Any]:
    rules: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if "drop" in line and "rosenpass" in line:
            rules.append(line)
        elif line.startswith("iifname") and line.endswith("drop"):
            rules.append(line)
    return {"holddown_on": len(rules) > 0, "rules": rules}


def parse_gateway_logs(text: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "bundle_serial": None,
        "peer_count": 0,
        "key_relay": None,
        "pqsk_verified": False,
        "pqsk_sha3_prefix": None,
        "holddown_on": True,
        "holddown_reason": "",
        "rollback_refused": False,
    }
    for line in text.splitlines():
        m = _BUNDLE_RE.search(line)
        if m:
            info["bundle_serial"] = int(m.group(1))
            info["peer_count"] = int(m.group(2))
        m = _PQSK_VERIFIED_RE.search(line)
        if m:
            info["key_relay"] = m.group(1)
            info["pqsk_verified"] = True
            info["pqsk_sha3_prefix"] = m.group(2)[:16].upper()
        else:
            m2 = _PQSK_LOADED_RE.search(line)
            if m2:
                info["key_relay"] = m2.group(1)
        m = _HOLDDOWN_ON_RE.search(line)
        if m:
            info["holddown_on"] = True
            info["holddown_reason"] = m.group(1)
        m = _HOLDDOWN_OFF_RE.search(line)
        if m:
            info["holddown_on"] = False
            info["holddown_reason"] = m.group(1)
        if "rollback refused" in line.lower():
            info["rollback_refused"] = True
    return info


def parse_gatekeeper_logs(text: str) -> dict[str, Any]:
    by_route: dict[str, int] = {}
    by_decision: dict[str, int] = {
        "allow": 0,
        "deny": 0,
        "flag": 0,
        "approval_required": 0,
    }
    deny_reasons: dict[str, int] = {}
    recent: list[dict[str, Any]] = []
    startup: dict[str, Any] = {}
    total = 0

    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            idx = line.find("{")
            if idx < 0:
                continue
            line = line[idx:]
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        route = str(ev.get("route") or "")
        if route == "startup":
            startup = {
                "merlin": bool(ev.get("merlin")),
                "merlin_error": ev.get("merlin_error"),
                "tools": ev.get("tools") or [],
                "threshold": ev.get("threshold"),
                "output_mode": ev.get("output_mode"),
            }
            continue
        if not route:
            continue
        total += 1
        by_route[route] = by_route.get(route, 0) + 1
        decision = str(ev.get("decision") or "unknown")
        by_decision[decision] = by_decision.get(decision, 0) + 1
        reason = ev.get("reason")
        if decision != "allow" and isinstance(reason, str) and reason:
            deny_reasons[reason] = deny_reasons.get(reason, 0) + 1
        recent.append({
            "ts": ev.get("ts", ""),
            "route": route,
            "decision": decision,
            "reason": reason or "",
            "input": ev.get("input", ""),
            "tool": ev.get("tool"),
        })

    return {
        "total": total,
        "by_route": by_route,
        "by_decision": by_decision,
        "deny_reasons": deny_reasons,
        "recent": recent[-30:],
        "startup": startup,
    }


def parse_inference_logs(text: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "verified": False,
        "verify_ms": None,
        "verify_policy": None,
        "model_file": None,
        "model_name": None,
    }
    for line in text.splitlines():
        m = _INFERENCE_VERIFIED_RE.search(line)
        if m:
            info["verified"] = True
            info["verify_ms"] = int(m.group(1))
            info["verify_policy"] = m.group(2)
            info["model_file"] = m.group(3)
            info["model_name"] = m.group(4) or m.group(3)
    return info


def parse_manifest_gguf_sha3(text: str) -> str | None:
    for line in text.splitlines():
        m = _MANIFEST_GGUF_RE.match(line.strip())
        if m:
            return m.group(3)[:16].upper()
    return None


def parse_merged_logs(text: str, max_lines: int = 200) -> list[dict[str, str]]:
    events: list[dict[str, str]] = []
    for raw in text.splitlines():
        m = _COMPOSE_LOG_RE.match(raw)
        if m:
            svc, ts, msg = m.group(1), m.group(2), m.group(3)
        else:
            svc, ts, msg = "system", "", raw
        safe_msg = redact_text(msg)
        upper = safe_msg.upper()
        if "FATAL" in upper or "REFUSED" in upper or "ERROR" in upper or '"decision": "deny"' in safe_msg:
            level = "error"
        elif "WARN" in upper or "HOLDDOWN ON" in upper or '"decision": "approval_required"' in safe_msg:
            level = "warn"
        else:
            level = "info"
        events.append({"ts": ts, "service": svc, "level": level, "message": safe_msg[:500]})
    events.sort(key=lambda e: e["ts"])
    return events[-max_lines:]


@dataclass
class _PeerPskTracker:
    current_hash: str | None = None
    changed_at: float = 0.0
    rotations: int = 0


@dataclass
class _NodeTracker:
    psk_since: float = 0.0
    peers: dict[str, _PeerPskTracker] = field(default_factory=dict)
    prev_transfer: dict[str, tuple[float, int, int]] = field(default_factory=dict)
    sparkline: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=150))  # 5 min @ 2s


class GatekeeperAccumulator:
    """Running gatekeeper decision counters that never plateau at a tail window (Finding 8)."""

    def __init__(self) -> None:
        self.total = 0
        self.by_route: dict[str, int] = {}
        self.by_decision: dict[str, int] = {
            "allow": 0,
            "deny": 0,
            "flag": 0,
            "approval_required": 0,
        }
        self.deny_reasons: dict[str, int] = {}
        self.recent: deque[dict[str, Any]] = deque(maxlen=30)
        self.startup: dict[str, Any] = {}
        self.last_ts: str = ""
        self._seen_at_last_ts: set[str] = set()

    def ingest(self, text: str) -> dict[str, Any]:
        for raw in text.splitlines():
            line = raw.strip()
            if not line.startswith("{"):
                idx = line.find("{")
                if idx < 0:
                    continue
                line = line[idx:]
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            ts = str(ev.get("ts") or "")
            if ts and self.last_ts:
                if ts < self.last_ts:
                    continue
                if ts == self.last_ts and line in self._seen_at_last_ts:
                    continue
            if ts > self.last_ts:
                self.last_ts = ts
                self._seen_at_last_ts = {line}
            elif ts == self.last_ts and ts:
                self._seen_at_last_ts.add(line)

            route = str(ev.get("route") or "")
            if route == "startup":
                self.startup = {
                    "merlin": bool(ev.get("merlin")),
                    "merlin_error": ev.get("merlin_error"),
                    "tools": ev.get("tools") or [],
                    "threshold": ev.get("threshold"),
                    "output_mode": ev.get("output_mode"),
                }
                continue
            if not route:
                continue
            self.total += 1
            self.by_route[route] = self.by_route.get(route, 0) + 1
            decision = str(ev.get("decision") or "unknown")
            self.by_decision[decision] = self.by_decision.get(decision, 0) + 1
            reason = ev.get("reason")
            if decision != "allow" and isinstance(reason, str) and reason:
                self.deny_reasons[reason] = self.deny_reasons.get(reason, 0) + 1
            self.recent.append({
                "ts": ts,
                "route": route,
                "decision": decision,
                "reason": reason or "",
                "input": ev.get("input", ""),
                "tool": ev.get("tool"),
            })
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "by_route": dict(self.by_route),
            "by_decision": dict(self.by_decision),
            "deny_reasons": dict(self.deny_reasons),
            "recent": list(self.recent),
            "startup": dict(self.startup),
        }


class TelemetryCollector:
    """Polls live container telemetry (fast perimeter 2s, slow logs/provenance 5s) without exposing secrets."""

    def __init__(
        self,
        paths: C2Paths,
        runner: CommandRunner,
        state: StateStore,
        *,
        project_name: str = "wf-demo",
    ) -> None:
        self._paths = paths
        self._runner = runner
        self._state = state
        self._project = project_name
        self._lock = threading.Lock()
        self._nodes: dict[str, _NodeTracker] = {
            "node-a": _NodeTracker(),
            "node-b": _NodeTracker(),
        }
        self._gk_acc = GatekeeperAccumulator()
        self._last_slow_at = 0.0
        self._cached_gw_logs: dict[str, dict[str, Any]] = {}
        self._cached_door_a: dict[str, Any] = {"status": "absent", "restart_count": 0}
        self._cached_provenance: dict[str, Any] = {}
        self._cached_events: list[dict[str, str]] = []
        self._latest_snapshot: dict[str, Any] = {}

    def _cname(self, service: str) -> str:
        return f"{self._project}-{service}-1"

    def _update_node_psk_tracking(
        self,
        node: str,
        psk_entries: list[dict[str, Any]],
        peer_count: int,
        now: float,
    ) -> tuple[list[dict[str, Any]], int | None]:
        tracker = self._nodes[node]
        have = 0
        enriched: list[dict[str, Any]] = []
        for entry in psk_entries:
            pid = entry["peer"]
            pt = tracker.peers.setdefault(pid, _PeerPskTracker())
            h = entry["psk_hash"]
            if entry["psk_present"] and h:
                have += 1
                if pt.current_hash != h:
                    if pt.current_hash is not None:
                        pt.rotations += 1
                    pt.current_hash = h
                    pt.changed_at = now
                age_s = max(0, int(now - pt.changed_at)) if pt.changed_at > 0 else 0
            else:
                age_s = None
            enriched.append({
                "peer": pid,
                "psk_present": bool(entry["psk_present"]),
                "psk_hash": h,
                "age_s": age_s,
                "rotations": pt.rotations,
            })

        expected = max(peer_count, len(psk_entries), 1)
        settle_s = int(self._state.get("psk_settle_s", MIN_PSK_SETTLE_S))
        if have >= expected and len(psk_entries) > 0:
            if tracker.psk_since == 0.0:
                tracker.psk_since = now
            remaining = max(0, int(settle_s - (now - tracker.psk_since)))
        else:
            tracker.psk_since = 0.0
            remaining = settle_s
        return enriched, remaining

    def _update_transfer_tracking(
        self,
        node: str,
        transfers: list[dict[str, Any]],
        now: float,
    ) -> dict[str, Any]:
        tracker = self._nodes[node]
        total_rx_rate = 0.0
        total_tx_rate = 0.0
        peers_out: list[dict[str, Any]] = []
        for t in transfers:
            pid = t["peer"]
            rx, tx = t["rx_bytes"], t["tx_bytes"]
            rx_rate = 0.0
            tx_rate = 0.0
            prev = tracker.prev_transfer.get(pid)
            if prev is not None:
                dt = max(0.1, now - prev[0])
                rx_rate = max(0.0, (rx - prev[1]) / dt)
                tx_rate = max(0.0, (tx - prev[2]) / dt)
            tracker.prev_transfer[pid] = (now, rx, tx)
            total_rx_rate += rx_rate
            total_tx_rate += tx_rate
            peers_out.append({
                "peer": pid,
                "rx_bytes": rx,
                "tx_bytes": tx,
                "rx_bps": round(rx_rate, 1),
                "tx_bps": round(tx_rate, 1),
            })
        tracker.sparkline.append({
            "ts": int(now),
            "rx_bps": round(total_rx_rate, 1),
            "tx_bps": round(total_tx_rate, 1),
        })
        return {
            "peers": peers_out,
            "sparkline": list(tracker.sparkline),
        }

    def collect_node(
        self,
        node: str,
        now: float,
        *,
        refresh_logs: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
        cname = self._cname(node)
        insp = self._runner.run(
            ["docker", "inspect", "-f", "{{.State.Status}} {{.RestartCount}} {{.State.StartedAt}}", cname],
            step_id="poll",
            timeout=5.0,
            record_audit=False,
        )
        cstate = parse_container_inspect(insp.stdout if insp.rc == 0 else "")

        if refresh_logs or node not in self._cached_gw_logs:
            logs_res = self._runner.run(
                ["docker", "logs", "--tail", "200", cname],
                step_id="poll",
                timeout=5.0,
                record_audit=False,
            )
            self._cached_gw_logs[node] = parse_gateway_logs(
                (logs_res.stdout + "\n" + logs_res.stderr) if logs_res.rc == 0 else ""
            )
        gw_log = self._cached_gw_logs[node]

        nft_hold = {"holddown_on": gw_log["holddown_on"], "rules": []}
        handshakes: list[dict[str, Any]] = []
        psk_raw: list[dict[str, Any]] = []
        transfers_raw: list[dict[str, Any]] = []

        if cstate["status"] == "running":
            nft_res = self._runner.run(
                ["docker", "exec", cname, "nft", "list", "chain", "inet", "wallfacer", "holddown_in"],
                step_id="poll",
                timeout=5.0,
                record_audit=False,
            )
            if nft_res.rc == 0:
                nft_hold = parse_nft_holddown(nft_res.stdout)

            hs_res = self._runner.run(
                ["docker", "exec", cname, "wg", "show", "rosenpass0", "latest-handshakes"],
                step_id="poll",
                timeout=5.0,
                record_audit=False,
            )
            if hs_res.rc == 0:
                handshakes = parse_wg_handshakes(hs_res.stdout, now=now)

            psk_res = self._runner.run(
                ["docker", "exec", cname, "sh", "-c", CONTAINER_PSK_HASH_CMD],
                step_id="poll",
                timeout=5.0,
                record_audit=False,
            )
            if psk_res.rc == 0:
                psk_raw = parse_wg_psk_hashes(psk_res.stdout)

            tr_res = self._runner.run(
                ["docker", "exec", cname, "wg", "show", "rosenpass0", "transfer"],
                step_id="poll",
                timeout=5.0,
                record_audit=False,
            )
            if tr_res.rc == 0:
                transfers_raw = parse_wg_transfer(tr_res.stdout)

        psk_enriched, settle_remaining = self._update_node_psk_tracking(
            node, psk_raw, gw_log["peer_count"], now
        )
        io_data = self._update_transfer_tracking(node, transfers_raw, now)

        perimeter = {
            "status": cstate["status"],
            "restart_count": cstate["restart_count"],
            "started_at": cstate.get("started_at", ""),
            "bundle_serial": gw_log["bundle_serial"],
            "peer_count": gw_log["peer_count"],
            "key_relay": gw_log["key_relay"],
            "pqsk_verified": gw_log["pqsk_verified"],
            "pqsk_sha3_prefix": gw_log["pqsk_sha3_prefix"],
            "holddown_on": nft_hold["holddown_on"],
            "holddown_reason": gw_log["holddown_reason"],
            "settle_remaining_s": 0 if not nft_hold["holddown_on"] else settle_remaining,
            "rollback_refused": gw_log["rollback_refused"],
        }
        tunnel = {
            "handshakes": handshakes,
            "psks": psk_enriched,
        }
        return perimeter, tunnel, io_data, cstate

    def collect_provenance(self) -> dict[str, Any]:
        st = self._state.snapshot()
        inf_name = self._cname("inference")
        gk_name = self._cname("gatekeeper")

        inf_logs = self._runner.run(
            ["docker", "logs", "--tail", "100", inf_name],
            step_id="poll",
            timeout=5.0,
            record_audit=False,
        )
        inf_info = parse_inference_logs((inf_logs.stdout + "\n" + inf_logs.stderr) if inf_logs.rc == 0 else "")

        manifest_path = self._paths.demo_dir / "models" / "current" / "MANIFEST.wfsig2"
        gguf_sha3 = None
        if manifest_path.is_file():
            try:
                gguf_sha3 = parse_manifest_gguf_sha3(manifest_path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                gguf_sha3 = None

        gk_health: dict[str, Any] = {"status": None, "merlin": st.get("merlin_loaded"), "tools": None}
        hz_res = self._runner.run(
            [
                "docker", "exec", gk_name, "python3", "-c",
                "import urllib.request, urllib.error, json; "
                "try:\n"
                " r=urllib.request.urlopen('http://127.0.0.1:8443/healthz', timeout=3)\n"
                " print(r.status, r.read().decode())\n"
                "except urllib.error.HTTPError as e:\n"
                " print(e.code, e.read().decode())\n",
            ],
            step_id="poll",
            timeout=5.0,
            record_audit=False,
        )
        if hz_res.rc == 0 and hz_res.stdout.strip():
            parts = hz_res.stdout.strip().split(" ", 1)
            if len(parts) == 2:
                try:
                    gk_health["status"] = int(parts[0])
                    body = json.loads(parts[1])
                    gk_health["merlin"] = bool(body.get("merlin"))
                    gk_health["tools"] = body.get("tools")
                except (ValueError, TypeError):
                    pass

        return {
            "model": {
                **inf_info,
                "gguf_sha3_prefix": gguf_sha3,
            },
            "fingerprints": st.get("fingerprints", {}),
            "ceremony_verified": bool(st.get("ceremony_verified", False)),
            "gatekeeper_health": gk_health,
        }

    def poll_once(self) -> dict[str, Any]:
        now = time.time()
        st = self._state.snapshot()
        slow_due = (now - self._last_slow_at >= 5.0) or not self._cached_provenance

        perim: dict[str, Any] = {}
        tunnel: dict[str, Any] = {}
        wg_io: dict[str, Any] = {}
        node_cstates: dict[str, dict[str, Any]] = {}

        for node in ("node-a", "node-b"):
            p, t, io, cs = self.collect_node(node, now, refresh_logs=slow_due)
            perim[node] = p
            tunnel[node] = t
            wg_io[node] = io
            node_cstates[node] = cs

        if slow_due:
            # Finding 5: inspect door-a StartedAt to detect stale network namespace after node-a restart
            door_insp = self._runner.run(
                ["docker", "inspect", "-f", "{{.State.Status}} {{.RestartCount}} {{.State.StartedAt}}", self._cname("door-a")],
                step_id="poll",
                timeout=5.0,
                record_audit=False,
            )
            self._cached_door_a = parse_container_inspect(door_insp.stdout if door_insp.rc == 0 else "")

            # Finding 8: incremental gatekeeper log ingestion using --since
            gk_argv = ["docker", "logs"]
            if self._gk_acc.last_ts:
                gk_argv += ["--since", self._gk_acc.last_ts]
            gk_argv.append(self._cname("gatekeeper"))
            gk_logs = self._runner.run(gk_argv, step_id="poll", timeout=5.0, record_audit=False)
            if gk_logs.rc == 0:
                self._gk_acc.ingest(gk_logs.stdout)

            self._cached_provenance = self.collect_provenance()

            compose_logs = self._runner.run(
                [
                    "docker", "compose",
                    "-f", str(self._paths.compose_file),
                    "--project-directory", str(self._paths.infra_dir),
                    "logs", "--timestamps", "--tail", "150", "--no-color",
                ],
                step_id="poll",
                timeout=5.0,
                record_audit=False,
            )
            self._cached_events = parse_merged_logs(compose_logs.stdout if compose_logs.rc == 0 else "")
            self._last_slow_at = now

        door_stale = is_door_stale(node_cstates.get("node-a", {}), self._cached_door_a)
        if "node-a" in perim:
            perim["node-a"]["door_a_stale"] = door_stale

        snapshot = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "gpu_mode": st.get("gpu_mode", "vulkan"),
            "steps": st.get("steps", {}),
            "perimeter": {
                "nodes": perim,
                "door_a_stale": door_stale,
                "dark_scan": st.get("last_dark_scan", {}),
            },
            "tunnel": tunnel,
            "data_io": {
                "wireguard": wg_io,
                "gatekeeper": self._gk_acc.snapshot(),
                "last_probe": st.get("last_probe", {}),
            },
            "provenance": self._cached_provenance,
            "events": self._cached_events,
        }
        with self._lock:
            self._latest_snapshot = snapshot
        return snapshot

    def latest(self) -> dict[str, Any]:
        with self._lock:
            if self._latest_snapshot:
                return self._latest_snapshot
        return {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "gpu_mode": self._state.get("gpu_mode", "vulkan"),
            "steps": self._state.get("steps", {}),
            "perimeter": {"nodes": {}, "dark_scan": self._state.get("last_dark_scan", {})},
            "tunnel": {},
            "data_io": {"wireguard": {}, "gatekeeper": {}, "last_probe": self._state.get("last_probe", {})},
            "provenance": {},
            "events": [],
        }
