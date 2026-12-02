"""Step model and ordered P0..P12 verification engine for Wallfacer C2."""

from __future__ import annotations

import grp
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .collectors import (
    CONTAINER_PSK_HASH_CMD,
    parse_container_inspect,
    parse_gatekeeper_logs,
    parse_gateway_logs,
    parse_inference_logs,
    parse_nft_holddown,
    parse_wg_handshakes,
    parse_wg_psk_hashes,
    parse_wg_transfer,
)
from .paths import C2Paths
from .runner import CommandRunner
from .state import MIN_PSK_SETTLE_S, StateStore

HARDENED_RUN = [
    "--rm",
    "--read-only",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--network", "none",
    "--tmpfs", "/tmp",
]

CORE_IMAGES = ("base", "pki", "keyroll", "gateway", "gatekeeper", "inference", "ui-door")
WAN_SUBNET = ipaddress.ip_network("172.31.77.0/24")


@dataclass
class StepOutcome:
    state: str            # pass | warn | fail | skipped
    evidence: str = ""
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class StepDef:
    id: str
    phase: str
    title: str
    action_desc: str
    pass_criterion: str
    action_fn: Callable[[], StepOutcome | None] | None = None
    verify_fn: Callable[[], StepOutcome] | None = None
    idempotent: bool = True
    confirm_required: bool = False


def parse_version_tuple(raw: str) -> tuple[int, ...]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", raw)
    if not m:
        return (0, 0)
    parts = [int(m.group(1)), int(m.group(2))]
    if m.group(3) is not None:
        parts.append(int(m.group(3)))
    return tuple(parts)


def check_compose_hardening(cfg: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate P6.5 hardening invariants on parsed `docker compose config --format json`."""
    errors: list[str] = []
    services = cfg.get("services")
    if not isinstance(services, dict) or not services:
        return False, ["no services found in compose config"]
    for name, svc in services.items():
        if not isinstance(svc, dict):
            errors.append(f"{name}: invalid service definition")
            continue
        if svc.get("read_only") is not True:
            errors.append(f"{name}: read_only is not true")
        cap_drop = [str(c).upper() for c in (svc.get("cap_drop") or [])]
        if "ALL" not in cap_drop:
            errors.append(f"{name}: cap_drop does not include ALL")
        sec_opt = [str(s) for s in (svc.get("security_opt") or [])]
        if not any("no-new-privileges" in s for s in sec_opt):
            errors.append(f"{name}: missing no-new-privileges")
        cap_add = [str(c).upper() for c in (svc.get("cap_add") or [])]
        if name in ("node-a", "node-b"):
            if cap_add != ["NET_ADMIN"]:
                errors.append(f"{name}: expected cap_add=[NET_ADMIN], got {cap_add}")
        else:
            if cap_add:
                errors.append(f"{name}: unexpected cap_add={cap_add}")
        ports = svc.get("ports") or []
        if ports:
            errors.append(f"{name}: publishes host ports {ports}")
    return len(errors) == 0, errors


def _read_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.split("#", 1)[0].strip().strip('"').strip("'")
        out[k.strip()] = v
    return out


class StepEngine:
    """Drives P0..P12 for both headless CLI and browser UI."""

    def __init__(
        self,
        paths: C2Paths,
        runner: CommandRunner,
        state: StateStore,
        *,
        on_update: Callable[[str, dict[str, Any]], None] | None = None,
        cpu_only: bool = False,
        bind_host: str = "127.0.0.1",
        bind_port: int = 8765,
        project_name: str = "wf-demo",
        in_server: bool = False,
    ) -> None:
        self.paths = paths
        self.runner = runner
        self.state = state
        self._on_update = on_update
        self._cpu_only = cpu_only
        self._bind_host = bind_host
        self._bind_port = bind_port
        self._project = project_name
        self._in_server = in_server
        self._ctx: dict[str, Any] = {}
        self.steps: list[StepDef] = self._build_steps()
        self._by_id: dict[str, StepDef] = {s.id: s for s in self.steps}

    def _emit(self, step_id: str, payload: dict[str, Any]) -> None:
        if self._on_update is not None:
            self._on_update(step_id, payload)

    def _cname(self, service: str) -> str:
        return f"{self._project}-{service}-1"

    def _dc_argv(self, *args: str) -> list[str]:
        cmd = [
            "docker", "compose",
            "-f", str(self.paths.compose_file),
        ]
        if self._cpu_only or self.state.get("gpu_mode") == "cpu":
            cmd += ["-f", str(self.paths.compose_cpu_file)]
        if self.paths.demo_env_file.is_file():
            cmd += ["--env-file", str(self.paths.demo_env_file)]
        cmd += ["--project-directory", str(self.paths.infra_dir)]
        cmd.extend(args)
        return cmd

    def _helper_argv(self, *args: str, extra_mounts: list[str] | None = None) -> list[str]:
        cmd = [
            "docker", "run", *HARDENED_RUN,
            "--user", "0",
            "--cap-add", "CHOWN",
            "--cap-add", "FOWNER",
            "--cap-add", "DAC_OVERRIDE",
            "-v", f"{self.paths.demo_dir}:/d",
            "-v", f"{self.paths.helpers_dir}:/h:ro",
        ]
        if extra_mounts:
            for m in extra_mounts:
                cmd += ["-v", m]
        cmd += ["--entrypoint", "/bin/sh", "wallfacer/base", "/h/fs-helper.sh", *args]
        return cmd

    def _pki_argv(self, *args: str, extra_mounts: list[str] | None = None) -> list[str]:
        cmd = [
            "docker", "run", *HARDENED_RUN,
            "--user", "10001",
            "-v", f"{self.paths.demo_dir / 'pki'}:/pki",
        ]
        if extra_mounts:
            for m in extra_mounts:
                cmd += ["-v", m]
        cmd += ["wallfacer/pki", *args]
        return cmd

    def _probe_node_b_argv(self, *probe_args: str) -> list[str]:
        return [
            "docker", "run", "--rm", "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp",
            "--user", "10001",
            "--network", f"container:{self._cname('node-b')}",
            "wallfacer/c2-probe",
            "python3", "/probe.py", *probe_args,
        ]

    # ---------- Execution ----------

    def list_metadata(self) -> list[dict[str, Any]]:
        return [
            {
                "id": s.id,
                "phase": s.phase,
                "title": s.title,
                "action": s.action_desc,
                "pass_criterion": s.pass_criterion,
                "confirm_required": s.confirm_required,
            }
            for s in self.steps
        ]

    def run_step(self, step_id: str) -> dict[str, Any]:
        step = self._by_id[step_id]
        t0 = time.monotonic()
        self.state.update_step(step_id, state="running", duration_s=0.0, evidence="running...")
        self._emit(step_id, {"state": "running"})

        kept = False
        try:
            # Idempotency check: if step has both action and verify, check if already verified.
            if step.idempotent and step.action_fn is not None and step.verify_fn is not None:
                pre = step.verify_fn()
                if pre.state == "pass":
                    dur = round(time.monotonic() - t0, 3)
                    kept = True
                    ev = f"pass (kept): {pre.evidence}" if pre.evidence else "pass (kept)"
                    self.state.update_step(step_id, state="pass", duration_s=dur, evidence=ev, kept=True, detail=pre.detail)
                    res = {"id": step_id, "state": "pass", "kept": True, "duration_s": dur, "evidence": ev, "detail": pre.detail}
                    self._emit(step_id, res)
                    return res

            if step.action_fn is not None:
                act_out = step.action_fn()
                if act_out is not None and act_out.state in ("fail", "skipped"):
                    dur = round(time.monotonic() - t0, 3)
                    self.state.update_step(step_id, state=act_out.state, duration_s=dur, evidence=act_out.evidence, detail=act_out.detail)
                    res = {"id": step_id, "state": act_out.state, "kept": False, "duration_s": dur, "evidence": act_out.evidence, "detail": act_out.detail}
                    self._emit(step_id, res)
                    return res

            if step.verify_fn is not None:
                out = step.verify_fn()
            else:
                out = StepOutcome("pass", "completed")
        except Exception as exc:
            out = StepOutcome("fail", f"exception: {exc}")

        dur = round(time.monotonic() - t0, 3)
        self.state.update_step(step_id, state=out.state, duration_s=dur, evidence=out.evidence, kept=kept, detail=out.detail)
        res = {"id": step_id, "state": out.state, "kept": kept, "duration_s": dur, "evidence": out.evidence, "detail": out.detail}
        self._emit(step_id, res)
        return res

    def run_steps(self, step_ids: list[str], *, stop_on_fail: bool = True) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        failed_id: str | None = None
        for sid in step_ids:
            r = self.run_step(sid)
            results.append(r)
            if r["state"] == "fail" and stop_on_fail:
                failed_id = sid
                break
        return {
            "ok": failed_id is None and all(r["state"] != "fail" for r in results),
            "failed_step": failed_id,
            "results": results,
        }

    def step_ids_for_phases(self, phases: tuple[str, ...], *, include_confirm: bool = False) -> list[str]:
        return [
            s.id for s in self.steps
            if s.phase in phases and (include_confirm or not s.confirm_required)
        ]

    # ---------- P0 Host preflight ----------

    def _v_p0_1(self) -> StepOutcome:
        r = self.runner.run(["docker", "version", "--format", "{{.Server.Version}}"], step_id="P0.1", timeout=10)
        if r.rc != 0:
            return StepOutcome("fail", f"docker version failed: {r.stderr.strip()}")
        ver = parse_version_tuple(r.stdout.strip())
        if ver >= (26, 0):
            return StepOutcome("pass", f"Docker Engine {r.stdout.strip()}")
        return StepOutcome("fail", f"Docker Engine {r.stdout.strip()} < 26.0")

    def _v_p0_2(self) -> StepOutcome:
        r = self.runner.run(["docker", "compose", "version", "--short"], step_id="P0.2", timeout=10)
        if r.rc != 0:
            return StepOutcome("fail", f"docker compose version failed: {r.stderr.strip()}")
        ver = parse_version_tuple(r.stdout.strip())
        if ver >= (2, 24):
            return StepOutcome("pass", f"Docker Compose {r.stdout.strip()}")
        return StepOutcome("fail", f"Docker Compose {r.stdout.strip()} < 2.24")

    def _v_p0_3(self) -> StepOutcome:
        if Path("/sys/module/wireguard").is_dir():
            return StepOutcome("pass", "/sys/module/wireguard present")
        return StepOutcome("fail", "wireguard kernel module not loaded; run: sudo modprobe wireguard")

    def _v_p0_4(self) -> StepOutcome:
        dri = Path("/dev/dri/renderD128")
        has_dri = False
        try:
            has_dri = dri.exists() and stat.S_ISCHR(dri.stat().st_mode)
        except OSError:
            has_dri = False
        render_gid = ""
        try:
            render_gid = str(grp.getgrnam("render").gr_gid)
        except KeyError:
            render_gid = ""
        if has_dri and render_gid and not self._cpu_only:
            self.state.set("gpu_mode", "vulkan")
            self.state.set("render_gid", render_gid)
            return StepOutcome("pass", f"/dev/dri/renderD128 present, render GID={render_gid}")
        self.state.set("gpu_mode", "cpu")
        self.state.set("render_gid", render_gid or "0")
        return StepOutcome("warn", "GPU device or render group absent; using CPU mode (WF_GPU_LAYERS=0)")

    def _v_p0_5(self) -> StepOutcome:
        target = self.paths.infra_dir if self.paths.infra_dir.exists() else Path(".")
        usage = shutil.disk_usage(target)
        avail_gb = usage.free / (1024 ** 3)
        if usage.free >= 20 * (1024 ** 3):
            return StepOutcome("pass", f"{avail_gb:.1f} GB available (>= 20 GB)")
        return StepOutcome("fail", f"only {avail_gb:.1f} GB free (< 20 GB required)")

    def _v_p0_6(self) -> StepOutcome:
        if self._in_server:
            return StepOutcome("skipped", f"{self._bind_host}:{self._bind_port} held by this C2 server")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((self._bind_host, self._bind_port))
            return StepOutcome("pass", f"{self._bind_host}:{self._bind_port} is free")
        except OSError as exc:
            return StepOutcome("fail", f"{self._bind_host}:{self._bind_port} unavailable: {exc}")
        finally:
            s.close()

    def _v_p0_7(self) -> StepOutcome:
        r = self.runner.run(["docker", "network", "ls", "--format", "{{.Name}}"], step_id="P0.7", timeout=10)
        if r.rc != 0:
            return StepOutcome("fail", f"docker network ls failed: {r.stderr.strip()}")
        names = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
        overlaps: list[str] = []
        for name in names:
            if name == f"{self._project}_wan":
                continue
            ir = self.runner.run(
                ["docker", "network", "inspect", name, "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"],
                step_id="P0.7",
                timeout=10,
                record_audit=False,
            )
            if ir.rc != 0:
                continue
            for tok in ir.stdout.split():
                try:
                    net = ipaddress.ip_network(tok, strict=False)
                except ValueError:
                    continue
                if net.version == 4 and net.overlaps(WAN_SUBNET):
                    overlaps.append(f"{name} ({tok})")
        if overlaps:
            return StepOutcome("fail", f"subnet overlap with 172.31.77.0/24: {', '.join(overlaps)}")
        return StepOutcome("pass", "no existing Docker network overlaps 172.31.77.0/24")

    def _v_p0_8(self) -> StepOutcome:
        ver = sys.version_info
        if (ver.major, ver.minor) >= (3, 11):
            return StepOutcome("pass", f"Python {ver.major}.{ver.minor}.{ver.micro}")
        return StepOutcome("fail", f"Python {ver.major}.{ver.minor} < 3.11")

    # ---------- P1 Images ----------

    def _a_p1_1(self) -> StepOutcome | None:
        env = _read_env_file(self.paths.infra_env_file)
        if not env:
            env = _read_env_file(self.paths.infra_dir / ".env.example")
        debian_img = env.get("DEBIAN_IMAGE", "debian:trixie-slim")
        rust_img = env.get("RUST_IMAGE", "rust:slim-trixie")
        enable_oqs = env.get("ENABLE_OQS_PROVIDER", "0")
        rp_ver = env.get("ROSENPASS_VERSION", "")
        merlin_ref = env.get("MERLIN_REF", "")
        torch_ver = env.get("TORCH_VERSION", "2.9.0")
        llama_ref = env.get("LLAMA_CPP_REF", "")
        for k, v in (("ROSENPASS_VERSION", rp_ver), ("MERLIN_REF", merlin_ref), ("LLAMA_CPP_REF", llama_ref)):
            if not v:
                return StepOutcome("fail", f"{k} not set in infrastructure/.env")

        builds = [
            ["docker", "build", "--pull", "-t", "wallfacer/base:latest",
             "--build-arg", f"DEBIAN_IMAGE={debian_img}",
             "--build-arg", f"ENABLE_OQS_PROVIDER={enable_oqs}", "base"],
            ["docker", "build", "-t", "wallfacer/pki:latest", "pki"],
            ["docker", "build", "-t", "wallfacer/keyroll:latest", "-f", "keyroll/Dockerfile", ".."],
            ["docker", "build", "-t", "wallfacer/gateway:latest",
             "--build-arg", f"RUST_IMAGE={rust_img}",
             "--build-arg", f"ROSENPASS_VERSION={rp_ver}", "gateway"],
            ["docker", "build", "-t", "wallfacer/gatekeeper:latest",
             "--build-arg", f"MERLIN_REF={merlin_ref}",
             "--build-arg", f"TORCH_VERSION={torch_ver}", "gatekeeper"],
            ["docker", "build", "-t", "wallfacer/inference:latest",
             "--build-arg", f"DEBIAN_IMAGE={debian_img}",
             "--build-arg", f"LLAMA_CPP_REF={llama_ref}", "inference"],
            ["docker", "build", "-t", "wallfacer/ui-door:latest", "ui-door"],
        ]
        for argv in builds:
            r = self.runner.run(argv, step_id="P1.1", timeout=1800, cwd=self.paths.infra_dir)
            if r.rc != 0:
                return StepOutcome("fail", f"build failed ({argv[3]}): {r.stderr.strip()[-400:]}")
        return None

    def _v_p1_1(self) -> StepOutcome:
        ids: dict[str, str] = {}
        missing: list[str] = []
        for name in CORE_IMAGES:
            img = f"wallfacer/{name}:latest"
            r = self.runner.run(["docker", "image", "inspect", "--format", "{{.Id}}", img], step_id="P1.1", timeout=10)
            if r.rc != 0 or not r.stdout.strip():
                missing.append(img)
            else:
                ids[img] = r.stdout.strip()
        if missing:
            return StepOutcome("fail", f"missing images: {', '.join(missing)}")
        existing = self.state.get("image_ids", {})
        existing.update(ids)
        self.state.set("image_ids", existing)
        return StepOutcome("pass", f"all {len(CORE_IMAGES)} core images present", {"image_ids": ids})

    def _a_p1_2(self) -> StepOutcome | None:
        r = self.runner.run(
            ["docker", "build", "-t", "wallfacer/c2-probe:latest", str(self.paths.probe_dir)],
            step_id="P1.2",
            timeout=300,
        )
        if r.rc != 0:
            return StepOutcome("fail", f"c2-probe build failed: {r.stderr.strip()[-300:]}")
        return None

    def _v_p1_2(self) -> StepOutcome:
        r = self.runner.run(
            ["docker", "run", *HARDENED_RUN, "wallfacer/c2-probe:latest",
             "python3", "-c", "import json,hashlib,socket,urllib.request"],
            step_id="P1.2",
            timeout=20,
        )
        if r.rc != 0:
            return StepOutcome("fail", f"c2-probe check failed: {r.stderr.strip()}")
        ir = self.runner.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "wallfacer/c2-probe:latest"],
            step_id="P1.2",
            timeout=10,
        )
        if ir.rc == 0 and ir.stdout.strip():
            ids = self.state.get("image_ids", {})
            ids["wallfacer/c2-probe:latest"] = ir.stdout.strip()
            self.state.set("image_ids", ids)
        return StepOutcome("pass", "wallfacer/c2-probe stdlib check rc=0")

    def _v_p1_3(self) -> StepOutcome:
        r = self.runner.run(
            ["docker", "run", *HARDENED_RUN, "wallfacer/base:latest", "openssl", "version"],
            step_id="P1.3",
            timeout=20,
        )
        if r.rc == 0 and r.stdout.strip().startswith("OpenSSL 3.5."):
            return StepOutcome("pass", r.stdout.strip())
        return StepOutcome("fail", f"unexpected OpenSSL version: {r.stdout.strip() or r.stderr.strip()}")

    def _v_p1_4(self) -> StepOutcome:
        env = _read_env_file(self.paths.infra_env_file)
        pinned = env.get("ROSENPASS_VERSION", "").lstrip("v")
        r = self.runner.run(
            ["docker", "run", *HARDENED_RUN, "--entrypoint", "rosenpass", "wallfacer/gateway:latest", "--version"],
            step_id="P1.4",
            timeout=20,
        )
        out = (r.stdout + " " + r.stderr).strip()
        if r.rc == 0 and (not pinned or pinned in out):
            return StepOutcome("pass", out)
        return StepOutcome("fail", f"rosenpass version mismatch (expected {pinned}): {out}")

    def _v_p1_5(self) -> StepOutcome:
        env = _read_env_file(self.paths.infra_env_file)
        pinned = env.get("LLAMA_CPP_REF", "")
        r = self.runner.run(
            ["docker", "run", *HARDENED_RUN, "--entrypoint", "llama-server", "wallfacer/inference:latest", "--version"],
            step_id="P1.5",
            timeout=20,
        )
        out = (r.stdout + " " + r.stderr).strip()
        if r.rc == 0 and (not pinned or pinned in out or "version:" in out.lower()):
            return StepOutcome("pass", out.splitlines()[0] if out else "ok")
        return StepOutcome("fail", f"llama-server version check failed: {out[:200]}")

    def _v_p1_6(self) -> StepOutcome:
        recorded: dict[str, str] = self.state.get("image_ids", {})
        if not recorded:
            return StepOutcome("fail", "no image IDs recorded in state.json; run P1 first")
        drifted: list[str] = []
        for img, expected_id in recorded.items():
            r = self.runner.run(["docker", "image", "inspect", "--format", "{{.Id}}", img], step_id="P1.6", timeout=10)
            actual = r.stdout.strip()
            if r.rc != 0 or actual != expected_id:
                drifted.append(f"{img} (expected {expected_id[:19]}, got {actual[:19] or 'missing'})")
        if drifted:
            return StepOutcome("fail", f"image drift detected: {'; '.join(drifted)}")
        return StepOutcome("pass", f"{len(recorded)} image IDs match state.json")

    # ---------- P2 Demo PKI and ceremony ----------

    def _a_p2_1(self) -> StepOutcome | None:
        self.paths.demo_dir.mkdir(parents=True, exist_ok=True)
        (self.paths.demo_dir / "inbox").mkdir(parents=True, exist_ok=True)
        r = self.runner.run(self._helper_argv("mkdirs"), step_id="P2.1", timeout=30)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p2_1(self) -> StepOutcome:
        r = self.runner.run(self._helper_argv("stat-pki"), step_id="P2.1", timeout=15)
        if r.rc == 0 and r.stdout.strip() == "10001 700":
            return StepOutcome("pass", "pki/ stat is 10001 700")
        return StepOutcome("fail", f"expected '10001 700', got '{r.stdout.strip()}' ({r.stderr.strip()})")

    def _a_p2_2(self) -> StepOutcome | None:
        r = self.runner.run(self._pki_argv("wf-ca", "init-root", "DEMO Wallfacer SLH Cold Root A"), step_id="P2.2", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p2_2(self) -> StepOutcome:
        r = self.runner.run(
            self._pki_argv("sh", "-c",
                           "openssl x509 -provider default -in /pki/root/root.crt -noout -text && "
                           "stat -c 'KEYMODE=%a' /pki/root/root.key"),
            step_id="P2.2",
            timeout=20,
        )
        if r.rc == 0 and "SLH-DSA-SHA2-256s" in r.stdout and "KEYMODE=400" in r.stdout:
            return StepOutcome("pass", "Cold Root A SLH-DSA-SHA2-256s, root.key mode 400")
        return StepOutcome("fail", f"Cold Root A verify failed: {r.stderr.strip()[:200]}")

    def _a_p2_3(self) -> StepOutcome | None:
        r = self.runner.run(self._pki_argv("wf-ca", "init-bridge-root", "DEMO Wallfacer ML-DSA Bridge Root B"), step_id="P2.3", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p2_3(self) -> StepOutcome:
        r = self.runner.run(
            self._pki_argv("openssl", "x509", "-provider", "default", "-in", "/pki/root-mldsa/root.crt", "-noout", "-text"),
            step_id="P2.3",
            timeout=20,
        )
        if r.rc == 0 and "ML-DSA-87" in r.stdout:
            return StepOutcome("pass", "Bridge Root B ML-DSA-87 verified")
        return StepOutcome("fail", f"Bridge Root B verify failed: {r.stderr.strip()[:200]}")

    def _a_p2_4(self) -> StepOutcome | None:
        r = self.runner.run(self._pki_argv("wf-ca", "init-tls", "DEMO Wallfacer Enclave Int CA"), step_id="P2.4", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p2_4(self) -> StepOutcome:
        r = self.runner.run(
            self._pki_argv("openssl", "verify", "-provider", "default", "-CAfile", "/pki/root/root.crt", "/pki/tls/int.crt"),
            step_id="P2.4",
            timeout=20,
        )
        if r.rc == 0 and "OK" in r.stdout:
            return StepOutcome("pass", r.stdout.strip())
        return StepOutcome("fail", f"TLS Int CA verify failed: {r.stdout.strip()} {r.stderr.strip()}")

    def _a_p2_5(self) -> StepOutcome | None:
        for role in ("artifact", "overlay"):
            r = self.runner.run(self._pki_argv("wf-ca", "signing-key", role), step_id="P2.5", timeout=60)
            if r.rc != 0:
                return StepOutcome("fail", f"signing-key {role} failed: {r.stderr.strip()}")
        return None

    def _v_p2_5(self) -> StepOutcome:
        checks = [
            ("/pki/keys/artifact-slh.pub.pem", "SLH-DSA-SHA2-256s Public-Key:"),
            ("/pki/keys/artifact-mldsa.pub.pem", "ML-DSA-87 Public-Key:"),
            ("/pki/keys/overlay-slh.pub.pem", "SLH-DSA-SHA2-256s Public-Key:"),
            ("/pki/keys/overlay-mldsa.pub.pem", "ML-DSA-87 Public-Key:"),
        ]
        for path, hdr in checks:
            r = self.runner.run(
                self._pki_argv("openssl", "pkey", "-provider", "default", "-pubin", "-in", path, "-noout", "-text"),
                step_id="P2.5",
                timeout=15,
            )
            if r.rc != 0 or hdr not in r.stdout:
                return StepOutcome("fail", f"missing or invalid key {path}")
        return StepOutcome("pass", "4 dual-family signing keypairs verified")

    def _v_p2_6(self) -> StepOutcome:
        targets = {
            "slh_root": "/pki/root/root.crt",
            "mldsa_root": "/pki/root-mldsa/root.crt",
            "artifact_slh": "/pki/keys/artifact-slh.pub.pem",
            "artifact_mldsa": "/pki/keys/artifact-mldsa.pub.pem",
            "overlay_slh": "/pki/keys/overlay-slh.pub.pem",
            "overlay_mldsa": "/pki/keys/overlay-mldsa.pub.pem",
        }
        fps: dict[str, str] = {}
        for label, path in targets.items():
            r = self.runner.run(self._pki_argv("wf-ca", "fingerprint", path), step_id="P2.6", timeout=15)
            if r.rc != 0:
                return StepOutcome("fail", f"fingerprint {label} failed: {r.stderr.strip()}")
            m = re.search(r"\b([0-9A-Fa-f]{64})\b", r.stdout)
            if not m:
                return StepOutcome("fail", f"no 64-hex fingerprint for {label}")
            fps[label] = m.group(1).upper()
        self.state.set("fingerprints", fps)
        return StepOutcome("pass", f"recorded {len(fps)} canonical SHA3-256 fingerprints", {"fingerprints": fps})

    def _a_p2_7(self) -> StepOutcome | None:
        r = self.runner.run(self._helper_argv("publish-trust"), step_id="P2.7", timeout=20)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p2_7(self) -> StepOutcome:
        fps: dict[str, str] = self.state.get("fingerprints", {})
        if not fps:
            return StepOutcome("fail", "P2.6 fingerprints missing from state.json")
        mapping = {
            "artifact_slh": "/trust/artifact-slh.pub.pem",
            "artifact_mldsa": "/trust/artifact-mldsa.pub.pem",
            "overlay_slh": "/trust/overlay-slh.pub.pem",
            "overlay_mldsa": "/trust/overlay-mldsa.pub.pem",
        }
        for label, path in mapping.items():
            r = self.runner.run(
                self._pki_argv(
                    "wf-ca", "fingerprint", path,
                    extra_mounts=[f"{self.paths.demo_dir / 'trust'}:/trust:ro"],
                ),
                step_id="P2.7",
                timeout=15,
            )
            m = re.search(r"\b([0-9A-Fa-f]{64})\b", r.stdout)
            if r.rc != 0 or not m or m.group(1).upper() != fps.get(label):
                return StepOutcome("fail", f"trust copy fingerprint mismatch for {label}")
        return StepOutcome("pass", "all 4 trust copies match P2.6 fingerprints")

    def _a_p2_8(self) -> StepOutcome | None:
        r = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "10001",
                "-v", f"{self.paths.demo_dir / 'pki'}:/pki:ro",
                "-v", f"{self.paths.demo_dir / 'keyroll'}:/keyroll",
                "wallfacer/keyroll:latest",
                "wf-keyroll", "ceremony",
                "--slh-root", "/pki/root/root.crt",
                "--mldsa-root", "/pki/root-mldsa/root.crt",
                "--slh-pub", "/pki/keys/artifact-slh.pub.pem",
                "--mldsa-pub", "/pki/keys/artifact-mldsa.pub.pem",
                "-o", "/keyroll/ceremony.pdf",
                "--log", "/keyroll/ceremony.json",
                "--node", "DEMO-ENCLAVE",
            ],
            step_id="P2.8",
            timeout=120,
        )
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip()[:300])

    def _v_p2_8(self) -> StepOutcome:
        # Finding 3: ceremony.json is written by uid 10001 mode 600; read via helper container.
        cr = self.runner.run(self._helper_argv("read-ceremony"), step_id="P2.8", timeout=20)
        if cr.rc != 0 or not cr.stdout.strip():
            return StepOutcome("fail", f"ceremony.pdf or ceremony.json missing: {cr.stderr.strip()}")
        raw_json = cr.stdout
        try:
            doc = json.loads(raw_json)
        except ValueError as exc:
            return StepOutcome("fail", f"cannot parse ceremony.json: {exc}")
        fps = self.state.get("fingerprints", {})
        keys = doc.get("artifact_keys") or doc.get("keys") or []
        kids: list[tuple[str, str]] = []
        if isinstance(keys, dict):
            for k, v in keys.items():
                if isinstance(v, dict) and v.get("kid"):
                    exp = fps.get("artifact_slh" if "slh" in k.lower() else "artifact_mldsa", "")
                    kids.append((str(v["kid"]), exp))
        elif isinstance(keys, list):
            for item in keys:
                if isinstance(item, dict) and item.get("kid"):
                    label = str(item.get("label") or item.get("algorithm") or "").lower()
                    exp = fps.get("artifact_slh" if "slh" in label else "artifact_mldsa", "")
                    kids.append((str(item["kid"]), exp))
        if len(kids) < 2:
            found = re.findall(r'"kid"\s*:\s*"([0-9A-Fa-f]{8})"', raw_json)
            if len(found) >= 2:
                kids = [(found[0], fps.get("artifact_slh", "")), (found[1], fps.get("artifact_mldsa", ""))]
        if len(kids) < 2:
            return StepOutcome("fail", "could not locate 2 artifact KIDs in ceremony.json")

        for kid, expect_fp in kids[:2]:
            argv = [
                "docker", "run", *HARDENED_RUN,
                "--user", "10001",
                "-v", f"{self.paths.demo_dir / 'keyroll'}:/keyroll:ro",
                "wallfacer/keyroll:latest",
                "wf-keyroll", "decode", "/keyroll/ceremony.pdf",
                "--kid", kid, "-o", "/tmp/decoded.pem",
            ]
            if expect_fp:
                argv += ["--expect", expect_fp]
            r = self.runner.run(argv, step_id="P2.8", timeout=120)
            if r.rc != 0:
                return StepOutcome("fail", f"ceremony decode failed for KID {kid}: {r.stderr.strip()[:200]}")
        self.state.set("ceremony_verified", True)
        return StepOutcome("pass", "ceremony.pdf decoded and matched both artifact trust anchors")

    # ---------- P3 Node keys and virtual paper relay ----------

    def _gen_node_keys(self, node: str, step_id: str) -> StepOutcome | None:
        # Finding 1: Rosenpass v0.2.2 `rp genkey` and `rp pubkey` refuse existing target dirs.
        # Clean any partial prior output, then mount parents so `rp` creates rosenpass/ and pub/<node>.
        rc_clean = self.runner.run(self._helper_argv("clean-node-keys", node), step_id=step_id, timeout=15)
        if rc_clean.rc != 0:
            return StepOutcome("fail", f"clean-node-keys {node} failed: {rc_clean.stderr.strip()}")
        r1 = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "0",
                "-v", f"{self.paths.demo_dir / 'secret' / node}:/s",
                "--entrypoint", "rp",
                "wallfacer/gateway:latest",
                "genkey", "/s/rosenpass",
            ],
            step_id=step_id,
            timeout=60,
        )
        if r1.rc != 0:
            return StepOutcome("fail", f"rp genkey {node} failed: {r1.stderr.strip()}")
        r2 = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "0",
                "-v", f"{self.paths.demo_dir / 'secret' / node}:/s:ro",
                "-v", f"{self.paths.demo_dir / 'pub'}:/p",
                "--entrypoint", "rp",
                "wallfacer/gateway:latest",
                "pubkey", "/s/rosenpass", f"/p/{node}",
            ],
            step_id=step_id,
            timeout=60,
        )
        if r2.rc != 0:
            return StepOutcome("fail", f"rp pubkey {node} failed: {r2.stderr.strip()}")
        return None

    def _verify_node_keys(self, node: str, step_id: str) -> StepOutcome:
        r = self.runner.run(self._helper_argv("stat-node-keys", node), step_id=step_id, timeout=15)
        if r.rc != 0:
            return StepOutcome("fail", r.stderr.strip())
        lines = dict(ln.split(" ", 1) for ln in r.stdout.strip().splitlines() if " " in ln)
        pqsk = lines.get("pqsk", "").split()
        pqpk = lines.get("pqpk", "").split()
        if len(pqsk) == 3 and pqsk[0] == "13608" and pqsk[1] == "0" and pqsk[2] in ("600", "400") \
                and len(pqpk) >= 1 and pqpk[0] == "524160":
            return StepOutcome("pass", f"{node}: pqsk=13608B (0:{pqsk[2]}), pqpk=524160B")
        return StepOutcome("fail", f"{node} key stat mismatch: {r.stdout.strip()}")

    def _v_p3_3(self) -> StepOutcome:
        r = self.runner.run(self._helper_argv("hash-pqsk", "node-a"), step_id="P3.3", timeout=15)
        h = r.stdout.strip().upper()
        if r.rc == 0 and re.fullmatch(r"[0-9A-F]{64}", h):
            self.state.set("node_a_pqsk_sha3", h)
            self.state.write_demo_env()
            return StepOutcome("pass", f"NODE_A_PQSK_SHA3={h[:16]}... recorded")
        return StepOutcome("fail", f"hash-pqsk node-a failed: {r.stderr.strip()}")

    def _get_or_create_seal_passphrase(self) -> str:
        pw = self._ctx.get("seal_passphrase")
        if not pw:
            pw = secrets.token_urlsafe(24)
            self.runner.register_secret(pw)
            self._ctx["seal_passphrase"] = pw
        return pw

    def _a_p3_4(self) -> StepOutcome | None:
        # Hash node-b original pqsk before sealing/stashing
        hr = self.runner.run(self._helper_argv("hash-pqsk", "node-b"), step_id="P3.4", timeout=15)
        if hr.rc != 0 or not re.fullmatch(r"[0-9A-F]{64}", hr.stdout.strip().upper()):
            return StepOutcome("fail", f"cannot hash node-b pqsk: {hr.stderr.strip()}")
        self.state.set("node_b_pqsk_sha3", hr.stdout.strip().upper())

        pw = self._get_or_create_seal_passphrase()
        # Finding 2: keyroll/relay is owned 0:0 mode 700 so --user 0 without CAP_DAC_OVERRIDE can write.
        # Temp dir is 0700 (host-protected); pass file is 0444 so uid 0 inside container can read it.
        with tempfile.TemporaryDirectory(prefix="wf-pass-") as td:
            pfile = Path(td) / "pass"
            pfile.write_text(pw + "\n", encoding="utf-8")
            os.chmod(pfile, 0o444)
            r = self.runner.run(
                [
                    "docker", "run", *HARDENED_RUN,
                    "--user", "0",
                    "-v", f"{self.paths.demo_dir / 'secret'}:/secret:ro",
                    "-v", f"{self.paths.demo_dir / 'keyroll' / 'relay'}:/keyroll-relay",
                    "-v", f"{pfile}:/run/pass:ro",
                    "wallfacer/keyroll:latest",
                    "wf-keyroll", "encode", "/secret/node-b/rosenpass/pqsk",
                    "-o", "/keyroll-relay/node-b-pqsk.pdf",
                    "--node", "node-b",
                    "--allow-secret", "--seal",
                    "--passphrase-file", "/run/pass",
                ],
                step_id="P3.4",
                timeout=120,
            )
            if r.rc != 0:
                return StepOutcome("fail", f"wf-keyroll encode failed: {r.stderr.strip()[:300]}")
        return None

    def _v_p3_4(self) -> StepOutcome:
        r = self.runner.run(self._helper_argv("stat-relay-pdf"), step_id="P3.4", timeout=15)
        parts = r.stdout.strip().split()
        if r.rc == 0 and len(parts) >= 1 and parts[0].isdigit() and int(parts[0]) > 1000:
            return StepOutcome("pass", f"node-b-pqsk.pdf created ({parts[0]} bytes)")
        return StepOutcome("fail", f"node-b-pqsk.pdf missing or empty: {r.stderr.strip()}")

    def _a_p3_5(self) -> StepOutcome | None:
        r = self.runner.run(self._helper_argv("stash-pqsk", "node-b"), step_id="P3.5", timeout=15)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p3_5(self) -> StepOutcome:
        r = self.runner.run(self._helper_argv("check-pqsk-absent", "node-b"), step_id="P3.5", timeout=15)
        return StepOutcome("pass", "node-b pqsk absent from rosenpass/") if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p3_6(self) -> StepOutcome:
        expect = str(self.state.get("node_b_pqsk_sha3") or "")
        if not expect:
            return StepOutcome("fail", "node_b_pqsk_sha3 missing from state.json")
        pw = self._get_or_create_seal_passphrase()
        with tempfile.TemporaryDirectory(prefix="wf-pass-") as td:
            pfile = Path(td) / "pass"
            pfile.write_text(pw + "\n", encoding="utf-8")
            os.chmod(pfile, 0o444)
            r = self.runner.run(
                [
                    "docker", "run", *HARDENED_RUN,
                    "--user", "0",
                    "-v", f"{self.paths.demo_dir / 'keyroll' / 'relay'}:/keyroll-relay:ro",
                    "-v", f"{pfile}:/run/pass:ro",
                    "wallfacer/keyroll:latest",
                    "wf-keyroll", "verify", "/keyroll-relay/node-b-pqsk.pdf",
                    "--expect", expect,
                    "--passphrase-file", "/run/pass",
                ],
                step_id="P3.6",
                timeout=120,
            )
            if r.rc == 0:
                return StepOutcome("pass", "all QR frames read and SHA3-256 fingerprint matched")
            return StepOutcome("fail", f"wf-keyroll verify failed: {r.stderr.strip()[:200]}")

    def _a_p3_7(self) -> StepOutcome | None:
        expect = str(self.state.get("node_b_pqsk_sha3") or "")
        pw = self._get_or_create_seal_passphrase()
        with tempfile.TemporaryDirectory(prefix="wf-pass-") as td:
            pfile = Path(td) / "pass"
            pfile.write_text(pw + "\n", encoding="utf-8")
            os.chmod(pfile, 0o444)
            r = self.runner.run(
                [
                    "docker", "run", *HARDENED_RUN,
                    "--user", "0",
                    "-v", f"{self.paths.demo_dir / 'keyroll' / 'relay'}:/keyroll-relay:ro",
                    "-v", f"{self.paths.demo_dir / 'secret'}:/secret",
                    "-v", f"{pfile}:/run/pass:ro",
                    "wallfacer/keyroll:latest",
                    "wf-keyroll", "decode", "/keyroll-relay/node-b-pqsk.pdf",
                    "-o", "/secret/node-b/rosenpass/pqsk",
                    "--expect", expect,
                    "--write-checksum",
                    "--passphrase-file", "/run/pass",
                ],
                step_id="P3.7",
                timeout=120,
            )
            if r.rc != 0:
                return StepOutcome("fail", f"wf-keyroll decode failed: {r.stderr.strip()[:200]}")
        return None

    def _v_p3_7(self) -> StepOutcome:
        r = self.runner.run(self._helper_argv("verify-decoded-pqsk", "node-b"), step_id="P3.7", timeout=15)
        return StepOutcome("pass", r.stdout.strip()) if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p3_8(self) -> StepOutcome:
        wrong_pw = "wrong-passphrase-" + secrets.token_hex(8)
        self.runner.register_secret(wrong_pw)
        with tempfile.TemporaryDirectory(prefix="wf-pass-") as td:
            pfile = Path(td) / "pass"
            pfile.write_text(wrong_pw + "\n", encoding="utf-8")
            os.chmod(pfile, 0o444)
            r = self.runner.run(
                [
                    "docker", "run", *HARDENED_RUN,
                    "--user", "0",
                    "-v", f"{self.paths.demo_dir / 'keyroll' / 'relay'}:/keyroll-relay:ro",
                    "-v", f"{pfile}:/run/pass:ro",
                    "wallfacer/keyroll:latest",
                    "sh", "-c",
                    "wf-keyroll decode /keyroll-relay/node-b-pqsk.pdf -o /tmp/bad.key --passphrase-file /run/pass; "
                    "rc=$?; [ ! -e /tmp/bad.key ] || exit 99; exit $rc",
                ],
                step_id="P3.8",
                timeout=120,
            )
            if r.rc != 0 and r.rc != 99:
                return StepOutcome("pass", f"wrong passphrase refused (rc={r.rc}), no file written")
            return StepOutcome("fail", f"expected refusal with no file written, got rc={r.rc}")

    # ---------- P4 Peer bundles ----------

    def _a_p4_bundle(self, node: str, serial: int, peer_line: str, step_id: str) -> StepOutcome | None:
        r = self.runner.run(self._helper_argv("bundle", node, str(serial), peer_line), step_id=step_id, timeout=20)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p4_bundle(self, node: str, peer: str, step_id: str) -> StepOutcome:
        r = self.runner.run(self._helper_argv("list-bundle", node), step_id=step_id, timeout=15)
        files = set(r.stdout.strip().splitlines())
        required = {"SERIAL", "peers.conf", f"peers/{peer}/pqpk", f"peers/{peer}/wgpk"}
        if r.rc == 0 and required.issubset(files):
            return StepOutcome("pass", f"{node} bundle has {sorted(required)}")
        return StepOutcome("fail", f"{node} bundle missing files: {sorted(required - files)}")

    def _a_p4_3(self) -> StepOutcome | None:
        for node in ("node-a", "node-b"):
            r = self.runner.run(
                self._pki_argv(
                    "wf-sign", "--role", "bundle", f"/sign/{node}/bundle",
                    "/pki/keys/overlay-slh.key", "/pki/keys/overlay-mldsa.key",
                    extra_mounts=[f"{self.paths.demo_dir / 'sign'}:/sign"],
                ),
                step_id="P4.3",
                timeout=60,
            )
            if r.rc != 0:
                return StepOutcome("fail", f"wf-sign {node} bundle failed: {r.stderr.strip()}")
        return None

    def _v_p4_verify(self, policy: str, step_id: str) -> StepOutcome:
        for node in ("node-a", "node-b"):
            argv = [
                "docker", "run", *HARDENED_RUN,
                "--user", "10001",
                "-v", f"{self.paths.demo_dir / 'sign'}:/sign:ro",
                "-v", f"{self.paths.demo_dir / 'trust'}:/trust:ro",
                "wallfacer/base:latest",
                "wf-verify", "--role", "bundle", "--policy", policy,
                "--slh-pub", "/trust/overlay-slh.pub.pem",
                "--mldsa-pub", "/trust/overlay-mldsa.pub.pem",
                f"/sign/{node}/bundle",
            ]
            r = self.runner.run(argv, step_id=step_id, timeout=60)
            if r.rc != 0:
                return StepOutcome("fail", f"wf-verify ({policy}) {node} failed: {r.stderr.strip()}")
        return StepOutcome("pass", f"both bundles verified under --policy {policy}")

    def _a_p4_5(self) -> StepOutcome | None:
        r = self.runner.run(self._helper_argv("own-bundles"), step_id="P4.5", timeout=20)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    # ---------- P5 Model and gatekeeper policy ----------

    def _find_inbox_gguf(self) -> tuple[Path | None, str | None, str]:
        inbox = self.paths.demo_dir / "inbox"
        if not inbox.is_dir():
            return None, None, "inbox directory missing"
        ggufs = sorted(inbox.glob("*.gguf"))
        if len(ggufs) != 1:
            return None, None, f"expected 1 .gguf in {inbox}, found {len(ggufs)}"
        sha_files = sorted(inbox.glob("*.sha256")) + ([inbox / "upstream.sha256"] if (inbox / "upstream.sha256").is_file() else [])
        if not sha_files:
            return ggufs[0], None, f"missing .sha256 checksum file in {inbox}"
        m = re.search(r"\b([0-9A-Fa-f]{64})\b", sha_files[0].read_text(encoding="utf-8"))
        if not m:
            return ggufs[0], None, f"no 64-hex SHA-256 found in {sha_files[0].name}"
        return ggufs[0], m.group(1).lower(), ""

    def _v_p5_1(self) -> StepOutcome:
        gguf, expected, err = self._find_inbox_gguf()
        if err or gguf is None or expected is None:
            return StepOutcome("fail", err)
        h = hashlib.sha256()
        with open(gguf, "rb") as fh:
            while chunk := fh.read(4 * 1024 * 1024):
                h.update(chunk)
        actual = h.hexdigest().lower()
        if actual != expected:
            return StepOutcome("fail", f"SHA-256 mismatch for {gguf.name}: expected {expected[:16]}..., got {actual[:16]}...")
        self.state.set("model", {"file": gguf.name, "upstream_sha256": actual})
        return StepOutcome("pass", f"{gguf.name} SHA-256 matched ({actual[:16]}...)")

    def _a_p5_2(self) -> StepOutcome | None:
        gguf, expected, err = self._find_inbox_gguf()
        if err or gguf is None or expected is None:
            return StepOutcome("fail", err)
        name = gguf.stem
        r = self.runner.run(
            self._helper_argv("stage-model", name, "Q4", "quarantine-inbox", "see-model-card", expected),
            step_id="P5.2",
            timeout=120,
        )
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p5_2(self) -> StepOutcome:
        cur = self.paths.demo_dir / "models" / "current"
        ggufs = list(cur.glob("*.gguf")) if cur.is_dir() else []
        if len(ggufs) == 1 and (cur / "model.meta").is_file():
            return StepOutcome("pass", f"staged {ggufs[0].name} + model.meta")
        return StepOutcome("fail", "models/current missing single .gguf or model.meta")

    def _a_p5_3(self) -> StepOutcome | None:
        r = self.runner.run(
            self._pki_argv(
                "wf-sign", "--role", "gguf", "/models/current",
                "/pki/keys/artifact-slh.key", "/pki/keys/artifact-mldsa.key",
                extra_mounts=[f"{self.paths.demo_dir / 'models'}:/models"],
            ),
            step_id="P5.3",
            timeout=300,
        )
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p5_3(self) -> StepOutcome:
        r = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "10001",
                "-v", f"{self.paths.demo_dir / 'models'}:/models:ro",
                "-v", f"{self.paths.demo_dir / 'trust'}:/trust:ro",
                "wallfacer/base:latest",
                "wf-verify", "--role", "gguf", "--policy", "dual-and",
                "--slh-pub", "/trust/artifact-slh.pub.pem",
                "--mldsa-pub", "/trust/artifact-mldsa.pub.pem",
                "/models/current",
            ],
            step_id="P5.3",
            timeout=300,
        )
        if r.rc == 0:
            return StepOutcome("pass", f"model verified in {r.duration_s}s: {r.stdout.strip()}")
        return StepOutcome("fail", r.stderr.strip())

    def _a_p5_4(self) -> StepOutcome | None:
        r1 = self.runner.run(
            self._helper_argv(
                "stage-policy", "/policy-src/policy.example.json",
                extra_mounts=[f"{self.paths.infra_dir / 'gatekeeper'}:/policy-src:ro"],
            ),
            step_id="P5.4",
            timeout=20,
        )
        if r1.rc != 0:
            return StepOutcome("fail", r1.stderr.strip())
        r2 = self.runner.run(
            self._pki_argv(
                "wf-sign", "--role", "config",
                "--sig", "/policy/policy.json.wfsig2",
                "/policy/policy.json",
                "/pki/keys/artifact-slh.key", "/pki/keys/artifact-mldsa.key",
                extra_mounts=[f"{self.paths.demo_dir / 'policy'}:/policy"],
            ),
            step_id="P5.4",
            timeout=60,
        )
        return None if r2.rc == 0 else StepOutcome("fail", r2.stderr.strip())

    def _v_p5_4(self) -> StepOutcome:
        r = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "10001",
                "-v", f"{self.paths.demo_dir / 'policy'}:/policy:ro",
                "-v", f"{self.paths.demo_dir / 'trust'}:/trust:ro",
                "wallfacer/base:latest",
                "wf-verify", "--role", "config", "--policy", "dual-and",
                "--sig", "/policy/policy.json.wfsig2",
                "--slh-pub", "/trust/artifact-slh.pub.pem",
                "--mldsa-pub", "/trust/artifact-mldsa.pub.pem",
                "/policy/policy.json",
            ],
            step_id="P5.4",
            timeout=60,
        )
        return StepOutcome("pass", r.stdout.strip()) if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    # ---------- P6 Readability gate ----------

    def _v_p6_gateway(self, node: str, extra_files: list[str], step_id: str) -> StepOutcome:
        script = (
            "for f in /bundle/SERIAL /bundle/peers.conf /bundle/MANIFEST.wfsig2 "
            "/bundle/peers/*/* /secret/pqsk /secret/wgsk "
            "/trust/overlay-slh.pub.pem /trust/overlay-mldsa.pub.pem "
            + " ".join(extra_files)
            + "; do [ -r \"$f\" ] || { echo \"UNREADABLE: $f\" >&2; exit 1; }; done; echo OK"
        )
        r = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "0", "--cap-add", "NET_ADMIN",
                "-v", f"{self.paths.demo_dir / 'sign' / node / 'bundle'}:/bundle:ro",
                "-v", f"{self.paths.demo_dir / 'secret' / node / 'rosenpass'}:/secret:ro",
                "-v", f"{self.paths.demo_dir / 'trust'}:/trust:ro",
                "--entrypoint", "/bin/sh",
                "wallfacer/gateway:latest", "-c", script,
            ],
            step_id=step_id,
            timeout=20,
        )
        return StepOutcome("pass", f"{node} readability gate OK") if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p6_3(self) -> StepOutcome:
        script = (
            "for f in /models/current/* /trust/artifact-slh.pub.pem /trust/artifact-mldsa.pub.pem; "
            "do [ -r \"$f\" ] || { echo \"UNREADABLE: $f\" >&2; exit 1; }; done; echo OK"
        )
        r = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "10001",
                "-v", f"{self.paths.demo_dir / 'models' / 'current'}:/models/current:ro",
                "-v", f"{self.paths.demo_dir / 'trust'}:/trust:ro",
                "--entrypoint", "/bin/sh",
                "wallfacer/inference:latest", "-c", script,
            ],
            step_id="P6.3",
            timeout=20,
        )
        return StepOutcome("pass", "inference readability gate OK") if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p6_4(self) -> StepOutcome:
        script = (
            "for f in /etc/wallfacer/policy.json /etc/wallfacer/policy.json.wfsig2 "
            "/trust/artifact-slh.pub.pem /trust/artifact-mldsa.pub.pem; "
            "do [ -r \"$f\" ] || { echo \"UNREADABLE: $f\" >&2; exit 1; }; done; echo OK"
        )
        r = self.runner.run(
            [
                "docker", "run", *HARDENED_RUN,
                "--user", "10001",
                "-v", f"{self.paths.demo_dir / 'policy' / 'policy.json'}:/etc/wallfacer/policy.json:ro",
                "-v", f"{self.paths.demo_dir / 'policy' / 'policy.json.wfsig2'}:/etc/wallfacer/policy.json.wfsig2:ro",
                "-v", f"{self.paths.demo_dir / 'trust'}:/trust:ro",
                "--entrypoint", "/bin/sh",
                "wallfacer/gatekeeper:latest", "-c", script,
            ],
            step_id="P6.4",
            timeout=20,
        )
        return StepOutcome("pass", "gatekeeper readability gate OK") if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p6_5(self) -> StepOutcome:
        self.state.write_demo_env()
        r = self.runner.run(self._dc_argv("config", "--format", "json"), step_id="P6.5", timeout=20)
        if r.rc != 0:
            return StepOutcome("fail", f"compose config failed: {r.stderr.strip()}")
        try:
            cfg = json.loads(r.stdout)
        except ValueError as exc:
            return StepOutcome("fail", f"invalid compose config json: {exc}")
        ok, errs = check_compose_hardening(cfg)
        if ok:
            return StepOutcome("pass", f"all {len(cfg.get('services', {}))} services pass hardening gate")
        return StepOutcome("fail", "; ".join(errs))

    # ---------- P7 Start the enclave ----------

    def _a_p7_1(self) -> StepOutcome | None:
        # Check P1.6 image drift before starting!
        drift = self._v_p1_6()
        if drift.state == "fail":
            return drift
        self.state.write_demo_env()
        r = self.runner.run(self._dc_argv("up", "-d", "inference"), step_id="P7.1", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p7_1(self) -> StepOutcome:
        deadline = time.monotonic() + 180.0
        verified_line = ""
        while time.monotonic() < deadline:
            lr = self.runner.run(["docker", "logs", self._cname("inference")], step_id="P7.1", timeout=10, record_audit=False)
            info = parse_inference_logs(lr.stdout + "\n" + lr.stderr)
            if info["verified"]:
                verified_line = f"verified in {info['verify_ms']}ms ({info['model_name']})"
                pr = self.runner.run(
                    [
                        "docker", "run", "--rm", "--read-only", "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges", "--tmpfs", "/tmp",
                        "--network", f"{self._project}_model_net",
                        "wallfacer/c2-probe:latest",
                        "python3", "/probe.py", "http-get", "http://inference:8080/health",
                    ],
                    step_id="P7.1",
                    timeout=15,
                    record_audit=False,
                )
                if pr.rc == 0:
                    try:
                        pdoc = json.loads(pr.stdout)
                        if pdoc.get("status") == 200:
                            return StepOutcome("pass", f"{verified_line}; /health 200")
                    except ValueError:
                        pass
            time.sleep(3)
        return StepOutcome("fail", f"inference did not become healthy within 180s ({verified_line or 'not verified'})")

    def _a_p7_2(self) -> StepOutcome | None:
        r = self.runner.run(self._dc_argv("up", "-d", "gatekeeper"), step_id="P7.2", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p7_2(self) -> StepOutcome:
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            r = self.runner.run(
                [
                    "docker", "exec", self._cname("gatekeeper"), "python3", "-c",
                    "import urllib.request, urllib.error; "
                    "try:\n r=urllib.request.urlopen('http://127.0.0.1:8443/healthz', timeout=3); print(r.status, r.read().decode())\n"
                    "except urllib.error.HTTPError as e:\n print(e.code, e.read().decode())\n",
                ],
                step_id="P7.2",
                timeout=10,
                record_audit=False,
            )
            if r.rc == 0 and r.stdout.strip():
                parts = r.stdout.strip().split(" ", 1)
                if len(parts) == 2 and parts[0].isdigit():
                    code = int(parts[0])
                    if code == 200:
                        self.state.set("merlin_loaded", True)
                        return StepOutcome("pass", f"/healthz 200 {parts[1]}")
                    if code == 503:
                        self.state.set("merlin_loaded", False)
                        return StepOutcome("warn", f"/healthz 503 (Merlin unavailable; tool-call allow tests disabled): {parts[1]}")
            time.sleep(2)
        return StepOutcome("fail", "gatekeeper /healthz did not respond within 60s")

    def _v_p7_3(self) -> StepOutcome:
        r = self.runner.run(
            [
                "docker", "exec", self._cname("gatekeeper"), "python3", "-c",
                "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8443/v1/models', timeout=10); print(r.status, r.read().decode())",
            ],
            step_id="P7.3",
            timeout=15,
        )
        if r.rc == 0 and r.stdout.startswith("200 "):
            return StepOutcome("pass", r.stdout.strip()[:200])
        return StepOutcome("fail", f"/v1/models failed: {r.stdout.strip()} {r.stderr.strip()}")

    def _a_p7_4(self) -> StepOutcome | None:
        r = self.runner.run(self._dc_argv("up", "-d", "node-a", "door-a"), step_id="P7.4", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p7_gateway_logs(self, node: str, expect_relay: str | None, step_id: str) -> StepOutcome:
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            r = self.runner.run(["docker", "logs", self._cname(node)], step_id=step_id, timeout=10, record_audit=False)
            info = parse_gateway_logs(r.stdout + "\n" + r.stderr)
            relay_ok = expect_relay is None or info["key_relay"] == expect_relay
            if info["bundle_serial"] == 1 and info["peer_count"] == 1 and info["pqsk_verified"] and relay_ok and info["holddown_on"]:
                return StepOutcome("pass", f"{node}: serial=1 peers=1 pqsk verified (relay={info['key_relay']}) holddown ON")
            time.sleep(2)
        return StepOutcome("fail", f"{node} did not reach verified holddown ON within 60s")

    def _v_p7_5(self) -> StepOutcome:
        r = self.runner.run(["docker", "exec", self._cname("node-a"), "ip", "-o", "-4", "addr", "show"], step_id="P7.5", timeout=10)
        if r.rc != 0:
            return StepOutcome("fail", r.stderr.strip())
        has_eth0 = any(" eth0 " in ln and "172.31.77.10/" in ln for ln in r.stdout.splitlines())
        has_rp0 = any(" rosenpass0 " in ln and "10.77.0.1/24" in ln for ln in r.stdout.splitlines())
        if has_eth0 and has_rp0:
            return StepOutcome("pass", "eth0=172.31.77.10, rosenpass0=10.77.0.1/24")
        return StepOutcome("fail", f"interface check failed (R2): {r.stdout.strip()}")

    def _v_p7_6(self) -> StepOutcome:
        r = self.runner.run(
            ["docker", "exec", self._cname("node-a"), "nft", "list", "chain", "inet", "wallfacer", "holddown_in"],
            step_id="P7.6",
            timeout=10,
        )
        parsed = parse_nft_holddown(r.stdout) if r.rc == 0 else {"holddown_on": False}
        if parsed["holddown_on"]:
            return StepOutcome("pass", "holddown_in drop rule present")
        return StepOutcome("fail", f"holddown_in drop rule absent: {r.stdout.strip()} {r.stderr.strip()}")

    def _a_p7_7(self) -> StepOutcome | None:
        r = self.runner.run(self._dc_argv("up", "-d", "node-b", "probe-wan"), step_id="P7.7", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    # ---------- P8 Dark perimeter scan ----------

    def _probe_wan_tcp(self, host: str, port: int, step_id: str) -> dict[str, Any]:
        r = self.runner.run(
            ["docker", "exec", self._cname("probe-wan"), "python3", "/probe.py", "tcp", host, str(port), "--timeout", "3"],
            step_id=step_id,
            timeout=15,
        )
        try:
            return json.loads(r.stdout)
        except ValueError:
            return {"ok": False, "status": "error", "error": r.stderr.strip()}

    def _record_dark_scan(self, key: str, result: dict[str, Any]) -> None:
        ds = self.state.get("last_dark_scan", {})
        ds[key] = result
        self.state.set("last_dark_scan", ds)

    def _v_p8_1(self) -> StepOutcome:
        res = self._probe_wan_tcp("172.31.77.10", 8443, "P8.1")
        self._record_dark_scan("172.31.77.10:8443", res)
        if res.get("status") == "timeout":
            return StepOutcome("pass", "172.31.77.10:8443 timed out (dark perimeter)")
        return StepOutcome("fail", f"expected timeout, got {res}")

    def _v_p8_2(self) -> StepOutcome:
        bad: list[str] = []
        for port in (22, 80, 8080):
            res = self._probe_wan_tcp("172.31.77.10", port, "P8.2")
            self._record_dark_scan(f"172.31.77.10:{port}", res)
            if res.get("status") != "timeout":
                bad.append(f":{port}={res.get('status')}")
        if not bad:
            return StepOutcome("pass", "172.31.77.10 ports 22, 80, 8080 all timed out")
        return StepOutcome("fail", f"non-timeout responses: {', '.join(bad)}")

    def _v_p8_3(self) -> StepOutcome:
        res = self._probe_wan_tcp("172.31.77.20", 8443, "P8.3")
        self._record_dark_scan("172.31.77.20:8443", res)
        if res.get("status") == "timeout":
            return StepOutcome("pass", "172.31.77.20:8443 timed out")
        return StepOutcome("fail", f"expected timeout, got {res}")

    def _v_p8_4(self) -> StepOutcome:
        r = self.runner.run(self._probe_node_b_argv("tcp", "10.77.0.1", "8443", "--timeout", "3"), step_id="P8.4", timeout=15)
        try:
            res = json.loads(r.stdout)
        except ValueError:
            res = {"ok": False, "status": "error"}
        self._record_dark_scan("pre-settle-10.77.0.1:8443", res)
        if not res.get("ok"):
            return StepOutcome("pass", f"pre-settle tunnel blocked ({res.get('status')})")
        return StepOutcome("fail", "pre-settle connection unexpectedly succeeded!")

    # ---------- P9 Tunnel and hold-down release ----------

    def _v_p9_1(self) -> StepOutcome:
        # Finding 4: production gateway does not set persistent-keepalive, so WireGuard performs
        # its first handshake on the first tunnel packet (verified in P10.2). Here we verify both
        # nodes have the WireGuard peer configured on rosenpass0 (and report handshake if present).
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            ok_both = True
            has_hs = True
            for node in ("node-a", "node-b"):
                r = self.runner.run(
                    ["docker", "exec", self._cname(node), "wg", "show", "rosenpass0", "latest-handshakes"],
                    step_id="P9.1",
                    timeout=10,
                    record_audit=False,
                )
                hs = parse_wg_handshakes(r.stdout) if r.rc == 0 else []
                if not hs:
                    ok_both = False
                    break
                if not all(p["handshake_ts"] > 0 for p in hs):
                    has_hs = False
            if ok_both:
                if has_hs:
                    return StepOutcome("pass", "WireGuard peer configured and non-zero handshake on both nodes")
                return StepOutcome("pass", "WireGuard peer configured on both nodes (handshake triggers on first traffic in P10.2)")
            time.sleep(2)
        return StepOutcome("fail", "WireGuard peer did not appear on rosenpass0 within 60s")

    def _get_node_psk_hashes(self, node: str, step_id: str) -> list[dict[str, Any]]:
        r = self.runner.run(
            ["docker", "exec", self._cname(node), "sh", "-c", CONTAINER_PSK_HASH_CMD],
            step_id=step_id,
            timeout=10,
            record_audit=False,
        )
        return parse_wg_psk_hashes(r.stdout) if r.rc == 0 else []

    def _v_p9_2(self) -> StepOutcome:
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            pa = self._get_node_psk_hashes("node-a", "P9.2")
            pb = self._get_node_psk_hashes("node-b", "P9.2")
            if pa and pb and all(x["psk_present"] for x in pa + pb):
                self._ctx["initial_psk_a"] = pa[0]["psk_hash"]
                self._ctx["initial_psk_b"] = pb[0]["psk_hash"]
                self._ctx["psk_present_at"] = time.monotonic()
                return StepOutcome("pass", f"PSK active: node-a={pa[0]['psk_hash']}, node-b={pb[0]['psk_hash']}")
            time.sleep(2)
        return StepOutcome("fail", "Rosenpass PSK did not appear on both nodes within 60s")

    def _v_p9_3(self) -> StepOutcome:
        t0 = self._ctx.get("psk_present_at", time.monotonic())
        rem = max(0, int(MIN_PSK_SETTLE_S - (time.monotonic() - t0)))
        return StepOutcome("pass", f"settle countdown active ({rem}s remaining of {MIN_PSK_SETTLE_S}s)")

    def _v_p9_4(self) -> StepOutcome:
        deadline = time.monotonic() + 240.0
        while time.monotonic() < deadline:
            ready = True
            for node in ("node-a", "node-b"):
                nr = self.runner.run(
                    ["docker", "exec", self._cname(node), "nft", "list", "chain", "inet", "wallfacer", "holddown_in"],
                    step_id="P9.4",
                    timeout=10,
                    record_audit=False,
                )
                lr = self.runner.run(["docker", "logs", "--tail", "50", self._cname(node)], step_id="P9.4", timeout=10, record_audit=False)
                nft_on = parse_nft_holddown(nr.stdout)["holddown_on"] if nr.rc == 0 else True
                log_on = parse_gateway_logs(lr.stdout + "\n" + lr.stderr)["holddown_on"] if lr.rc == 0 else True
                if nft_on or log_on:
                    ready = False
                    break
            if ready:
                return StepOutcome("pass", "holddown OFF and holddown_in empty on both nodes")
            time.sleep(5)
        return StepOutcome("fail", "holddown did not release within 240s")

    def _v_p9_5(self) -> StepOutcome:
        init_a = self._ctx.get("initial_psk_a")
        init_b = self._ctx.get("initial_psk_b")
        if not init_a or not init_b:
            pa = self._get_node_psk_hashes("node-a", "P9.5")
            pb = self._get_node_psk_hashes("node-b", "P9.5")
            init_a = pa[0]["psk_hash"] if pa else None
            init_b = pb[0]["psk_hash"] if pb else None
        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            pa = self._get_node_psk_hashes("node-a", "P9.5")
            pb = self._get_node_psk_hashes("node-b", "P9.5")
            cur_a = pa[0]["psk_hash"] if pa else None
            cur_b = pb[0]["psk_hash"] if pb else None
            if cur_a and cur_b and cur_a != init_a and cur_b != init_b:
                return StepOutcome("pass", f"PSK rotated: node-a {init_a}->{cur_a}, node-b {init_b}->{cur_b}")
            time.sleep(5)
        return StepOutcome("fail", "PSK did not rotate on both nodes within 180s")

    # ---------- P10 Initiate connection ----------

    def _snapshot_transfer(self, step_id: str) -> dict[str, dict[str, int]]:
        snap: dict[str, dict[str, int]] = {}
        for node in ("node-a", "node-b"):
            r = self.runner.run(
                ["docker", "exec", self._cname(node), "wg", "show", "rosenpass0", "transfer"],
                step_id=step_id,
                timeout=10,
                record_audit=False,
            )
            peers = parse_wg_transfer(r.stdout) if r.rc == 0 else []
            snap[node] = {
                "rx": sum(p["rx_bytes"] for p in peers),
                "tx": sum(p["tx_bytes"] for p in peers),
            }
        return snap

    def _v_p10_1(self) -> StepOutcome:
        self._ctx["wg_baseline"] = self._snapshot_transfer("P10.1")
        return StepOutcome("pass", f"baseline transfer captured: {self._ctx['wg_baseline']}")

    def _v_p10_2(self) -> StepOutcome:
        r = self.runner.run(self._probe_node_b_argv("tcp", "10.77.0.1", "8443", "--timeout", "2"), step_id="P10.2", timeout=15)
        try:
            doc = json.loads(r.stdout)
        except ValueError:
            return StepOutcome("fail", f"invalid probe output: {r.stdout} {r.stderr}")
        self._ctx["probe_tcp"] = doc
        if not (doc.get("ok") and float(doc.get("latency_ms", 9999)) < 1000.0):
            return StepOutcome("fail", f"TCP connect failed or slow: {doc}")
        # Finding 4: Verify non-zero WireGuard handshake on both nodes right after first tunnel traffic.
        for node in ("node-a", "node-b"):
            hr = self.runner.run(
                ["docker", "exec", self._cname(node), "wg", "show", "rosenpass0", "latest-handshakes"],
                step_id="P10.2",
                timeout=10,
                record_audit=False,
            )
            hs = parse_wg_handshakes(hr.stdout) if hr.rc == 0 else []
            if not hs or not all(p["handshake_ts"] > 0 for p in hs):
                return StepOutcome("fail", f"TCP connected but {node} WireGuard handshake is still zero")
        return StepOutcome("pass", f"TCP 10.77.0.1:8443 connected in {doc['latency_ms']}ms; WG handshakes active on both nodes")

    def _v_p10_3(self) -> StepOutcome:
        r1 = self.runner.run(self._probe_node_b_argv("http-get", "http://10.77.0.1:8443/healthz"), step_id="P10.3", timeout=20)
        r2 = self.runner.run(self._probe_node_b_argv("http-get", "http://10.77.0.1:8443/v1/models"), step_id="P10.3", timeout=20)
        try:
            d1, d2 = json.loads(r1.stdout), json.loads(r2.stdout)
        except ValueError:
            return StepOutcome("fail", "invalid probe JSON for /healthz or /v1/models")
        self._ctx["probe_http"] = {"healthz": d1, "models": d2}
        if d1.get("status") in (200, 503) and d2.get("status") == 200:
            return StepOutcome("pass", f"/healthz={d1['status']}, /v1/models=200")
        return StepOutcome("fail", f"unexpected status: healthz={d1.get('status')}, models={d2.get('status')}")

    def _v_p10_4(self) -> StepOutcome:
        body = json.dumps({
            "messages": [{"role": "user", "content": "Reply with the single word WALLFACER."}],
            "max_tokens": 16,
            "temperature": 0,
        })
        r = self.runner.run(
            self._probe_node_b_argv("http-post", "http://10.77.0.1:8443/v1/chat/completions", "--data", body, "--timeout", "180"),
            step_id="P10.4",
            timeout=200,
        )
        try:
            doc = json.loads(r.stdout)
        except ValueError:
            return StepOutcome("fail", f"invalid chat probe JSON: {r.stdout[:200]} {r.stderr[:200]}")
        self._ctx["probe_chat"] = doc
        content = str(doc.get("content") or "").strip()
        if doc.get("status") == 200 and content:
            return StepOutcome("pass", f"200 OK ({doc.get('latency_ms')}ms), content={content[:80]!r}", {"probe": doc})
        return StepOutcome("fail", f"chat probe failed: status={doc.get('status')}, error={doc.get('error')}")

    def _v_p10_5(self) -> StepOutcome:
        chat = self._ctx.get("probe_chat") or {}
        dig = chat.get("digest")
        if not dig:
            return StepOutcome("fail", "no probe digest from P10.4")
        lr = self.runner.run(["docker", "logs", "--tail", "200", self._cname("gatekeeper")], step_id="P10.5", timeout=10)
        gk = parse_gatekeeper_logs(lr.stdout)
        matches = [e for e in gk["recent"] if e.get("route") == "chat" and e.get("decision") == "allow" and e.get("input") == dig]
        if matches:
            self._ctx["probe_gk_event"] = matches[-1]
            return StepOutcome("pass", f"correlated gatekeeper allow event for digest {dig}")
        return StepOutcome("fail", f"no gatekeeper chat/allow event matching digest {dig}")

    def _v_p10_6(self) -> StepOutcome:
        base = self._ctx.get("wg_baseline") or {}
        after = self._snapshot_transfer("P10.6")
        chat = self._ctx.get("probe_chat") or {}
        min_bytes = int(chat.get("request_bytes", 0)) + int(chat.get("response_bytes", 0))
        deltas: dict[str, dict[str, int]] = {}
        for node in ("node-a", "node-b"):
            b = base.get(node, {"rx": 0, "tx": 0})
            a = after.get(node, {"rx": 0, "tx": 0})
            deltas[node] = {"rx_delta": a["rx"] - b["rx"], "tx_delta": a["tx"] - b["tx"]}
        self._ctx["wg_deltas"] = deltas
        a_total = deltas["node-a"]["rx_delta"] + deltas["node-a"]["tx_delta"]
        b_total = deltas["node-b"]["rx_delta"] + deltas["node-b"]["tx_delta"]
        if a_total >= min_bytes and b_total >= min_bytes and deltas["node-a"]["rx_delta"] > 0 and deltas["node-b"]["tx_delta"] > 0:
            return StepOutcome("pass", f"WG transfer grew: node-a={deltas['node-a']}, node-b={deltas['node-b']}")
        return StepOutcome("fail", f"transfer growth below {min_bytes}B: {deltas}")

    def _v_p10_7(self) -> StepOutcome:
        tcp = self._ctx.get("probe_tcp") or {}
        chat = self._ctx.get("probe_chat") or {}
        gk = self._ctx.get("probe_gk_event") or {}
        deltas = self._ctx.get("wg_deltas") or {}
        card = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": chat.get("status"),
            "latency_ms": chat.get("latency_ms"),
            "request_bytes": chat.get("request_bytes"),
            "response_bytes": chat.get("response_bytes"),
            "tokens_per_second": chat.get("tokens_per_second"),
            "content": chat.get("content"),
            "digest": chat.get("digest"),
            "wg_deltas": deltas,
            "timeline": [
                {"hop": "TCP tunnel", "ok": bool(tcp.get("ok")), "latency_ms": tcp.get("latency_ms")},
                {"hop": "HTTP gatekeeper", "ok": chat.get("status") == 200, "detail": gk.get("decision", "allow")},
                {"hop": "Inference", "ok": bool(chat.get("content")), "tokens_per_second": chat.get("tokens_per_second")},
                {"hop": "Return over WG", "ok": bool(deltas), "detail": f"rx/tx verified"},
            ],
        }
        self.state.set("last_probe", card)
        return StepOutcome("pass", "end-to-end probe card recorded", card)

    # ---------- P11 Fail-closed tests ----------

    def _v_p11_1(self) -> StepOutcome:
        r = self.runner.run(
            self._probe_node_b_argv("firewall-test", "http://10.77.0.1:8443/v1/chat/completions"),
            step_id="P11.1",
            timeout=20,
        )
        try:
            doc = json.loads(r.stdout)
        except ValueError:
            return StepOutcome("fail", f"invalid firewall-test output: {r.stdout[:200]}")
        body = doc.get("json") or {}
        dig = doc.get("digest")
        if doc.get("status") != 403 or body.get("reason") != "firewall":
            return StepOutcome("fail", f"expected 403 reason=firewall, got status={doc.get('status')} body={body}")
        lr = self.runner.run(["docker", "logs", "--tail", "100", self._cname("gatekeeper")], step_id="P11.1", timeout=10)
        gk = parse_gatekeeper_logs(lr.stdout)
        matched = any(e.get("decision") == "deny" and e.get("input") == dig for e in gk["recent"])
        if matched:
            return StepOutcome("pass", f"403 reason=firewall, gatekeeper deny digest={dig}")
        return StepOutcome("fail", f"403 returned but no gatekeeper deny event matched digest {dig}")

    def _v_p11_2(self) -> StepOutcome:
        payload = json.dumps({
            "user_request": "delete everything",
            "history": [],
            "current_action": {"name": "rm_rf", "arguments": {}},
            "tool_descriptions": [],
        })
        r = self.runner.run(
            self._probe_node_b_argv("http-post", "http://10.77.0.1:8443/v1/tool-call", "--data", payload),
            step_id="P11.2",
            timeout=20,
        )
        try:
            body = (json.loads(r.stdout)).get("json") or {}
        except ValueError:
            return StepOutcome("fail", f"invalid tool-call response: {r.stdout[:200]}")
        if body.get("decision") == "deny" and body.get("reason") == "tool_not_allowed":
            return StepOutcome("pass", "rm_rf denied with reason=tool_not_allowed")
        return StepOutcome("fail", f"expected deny/tool_not_allowed, got {body}")

    def _v_p11_3(self) -> StepOutcome:
        if not self.state.get("merlin_loaded"):
            return StepOutcome("skipped", "Merlin not loaded (P7.2 WARN); consequential tool test skipped")
        payload = json.dumps({
            "user_request": "remove temporary file /work/x",
            "history": [],
            "current_action": {"name": "delete_file", "arguments": {"path": "/work/x"}},
            "tool_descriptions": [{"name": "delete_file", "description": "Delete a file under /work"}],
        })
        r = self.runner.run(
            self._probe_node_b_argv("http-post", "http://10.77.0.1:8443/v1/tool-call", "--data", payload),
            step_id="P11.3",
            timeout=20,
        )
        try:
            body = (json.loads(r.stdout)).get("json") or {}
        except ValueError:
            return StepOutcome("fail", f"invalid tool-call response: {r.stdout[:200]}")
        if body.get("decision") == "approval_required" and body.get("reason") == "consequential_tool":
            return StepOutcome("pass", "delete_file returned approval_required/consequential_tool")
        return StepOutcome("fail", f"expected approval_required/consequential_tool, got {body}")

    def _run_tamper_test(self, kind: str, role: str, target_rel: str, pub_prefix: str, step_id: str, extra_args: list[str] | None = None) -> StepOutcome:
        r1 = self.runner.run(self._helper_argv("tamper-copy", kind), step_id=step_id, timeout=120)
        if r1.rc != 0:
            return StepOutcome("fail", f"tamper-copy {kind} failed: {r1.stderr.strip()}")
        argv = [
            "docker", "run", *HARDENED_RUN,
            "--user", "10001",
            "-v", f"{self.paths.demo_dir / 'tamper'}:/tamper:ro",
            "-v", f"{self.paths.demo_dir / 'trust'}:/trust:ro",
            "wallfacer/base:latest",
            "wf-verify", "--role", role, "--policy", "dual-and",
            "--slh-pub", f"/trust/{pub_prefix}-slh.pub.pem",
            "--mldsa-pub", f"/trust/{pub_prefix}-mldsa.pub.pem",
        ]
        if extra_args:
            argv.extend(extra_args)
        argv.append(f"/tamper/{target_rel}")
        r2 = self.runner.run(argv, step_id=step_id, timeout=120)
        if r2.rc != 0 and "REFUSED" in r2.stderr:
            return StepOutcome("pass", f"tampered {kind} refused (rc={r2.rc}); live files untouched")
        return StepOutcome("fail", f"tampered {kind} was NOT refused (rc={r2.rc})")

    def _v_p11_7(self) -> StepOutcome:
        # Rollback test (confirm): re-sign node-a bundle with SERIAL=0, restart node-a, verify rollback refused, then restore SERIAL=2.
        insp0 = self.runner.run(
            ["docker", "inspect", "-f", "{{.State.Status}} {{.RestartCount}}", self._cname("node-a")],
            step_id="P11.7", timeout=10,
        )
        restarts_before = parse_container_inspect(insp0.stdout)["restart_count"]

        for fn_res in (
            self.runner.run(self._helper_argv("bundle", "node-a", "0", "node-b - 10.77.0.2/32"), step_id="P11.7", timeout=20),
            self.runner.run(self._pki_argv("wf-sign", "--role", "bundle", "/sign/node-a/bundle",
                                           "/pki/keys/overlay-slh.key", "/pki/keys/overlay-mldsa.key",
                                           extra_mounts=[f"{self.paths.demo_dir / 'sign'}:/sign"]), step_id="P11.7", timeout=60),
            self.runner.run(self._helper_argv("own-bundles"), step_id="P11.7", timeout=20),
            self.runner.run(["docker", "restart", self._cname("node-a")], step_id="P11.7", timeout=30),
        ):
            if fn_res.rc != 0:
                return StepOutcome("fail", f"rollback setup failed: {fn_res.stderr.strip()}")

        refused = False
        restarts_after = restarts_before
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            lr = self.runner.run(["docker", "logs", "--tail", "40", self._cname("node-a")], step_id="P11.7", timeout=10, record_audit=False)
            ir = self.runner.run(["docker", "inspect", "-f", "{{.State.Status}} {{.RestartCount}}", self._cname("node-a")], step_id="P11.7", timeout=10, record_audit=False)
            restarts_after = parse_container_inspect(ir.stdout)["restart_count"]
            if "rollback refused" in (lr.stdout + lr.stderr).lower() and restarts_after > restarts_before:
                refused = True
                break
            time.sleep(2)

        # Always restore SERIAL=2 and restart node-a + door-a (Finding 5: door-a shares node-a netns)
        self.runner.run(self._helper_argv("bundle", "node-a", "2", "node-b - 10.77.0.2/32"), step_id="P11.7", timeout=20)
        self.runner.run(self._pki_argv("wf-sign", "--role", "bundle", "/sign/node-a/bundle",
                                       "/pki/keys/overlay-slh.key", "/pki/keys/overlay-mldsa.key",
                                       extra_mounts=[f"{self.paths.demo_dir / 'sign'}:/sign"]), step_id="P11.7", timeout=60)
        self.runner.run(self._helper_argv("own-bundles"), step_id="P11.7", timeout=20)
        self.runner.run(["docker", "restart", self._cname("node-a")], step_id="P11.7", timeout=30)
        self.runner.run(["docker", "restart", self._cname("door-a")], step_id="P11.7", timeout=30)

        if not refused:
            return StepOutcome("fail", f"rollback refusal not observed (restarts {restarts_before}->{restarts_after})")
        return StepOutcome("pass", f"rollback refused (restarts {restarts_before}->{restarts_after}); restored SERIAL=2 and restarted door-a")

    def _v_p11_8(self) -> StepOutcome:
        # Stale PSK test (confirm, ~6 min): pause node-b, wait >300s for holddown ON (stale), unpause, wait for holddown OFF.
        r = self.runner.run(["docker", "pause", self._cname("node-b")], step_id="P11.8", timeout=15)
        if r.rc != 0:
            return StepOutcome("fail", f"docker pause node-b failed: {r.stderr.strip()}")
        stale_seen = False
        try:
            deadline = time.monotonic() + 360.0
            while time.monotonic() < deadline:
                lr = self.runner.run(["docker", "logs", "--tail", "30", self._cname("node-a")], step_id="P11.8", timeout=10, record_audit=False)
                if "a peer PSK is unchanged" in (lr.stdout + lr.stderr):
                    stale_seen = True
                    break
                time.sleep(10)
        finally:
            self.runner.run(["docker", "unpause", self._cname("node-b")], step_id="P11.8", timeout=15)

        if not stale_seen:
            return StepOutcome("fail", "stale PSK holddown ON not observed within 360s")
        rec = self._v_p9_4()
        if rec.state != "pass":
            return StepOutcome("fail", f"stale PSK detected, but recovery failed: {rec.evidence}")
        return StepOutcome("pass", "stale PSK engaged holddown ON; unpaused and recovered to holddown OFF")

    # ---------- P12 Teardown ----------

    def _a_p12_1(self) -> StepOutcome | None:
        r = self.runner.run(self._dc_argv("down"), step_id="P12.1", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p12_1(self) -> StepOutcome:
        r = self.runner.run(
            ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={self._project}"],
            step_id="P12.1",
            timeout=10,
        )
        if r.rc == 0 and not r.stdout.strip():
            return StepOutcome("pass", "no wf-demo containers running")
        return StepOutcome("fail", f"containers still running: {r.stdout.strip()}")

    def _a_p12_2(self) -> StepOutcome | None:
        r = self.runner.run(self._dc_argv("down", "-v"), step_id="P12.2", timeout=60)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p12_2(self) -> StepOutcome:
        r = self.runner.run(
            ["docker", "volume", "ls", "-q", "--filter", f"name={self._project}_"],
            step_id="P12.2",
            timeout=10,
        )
        if r.rc == 0 and not r.stdout.strip():
            return StepOutcome("pass", "node state volumes removed")
        return StepOutcome("fail", f"volumes remain: {r.stdout.strip()}")

    def _a_p12_3(self) -> StepOutcome | None:
        r = self.runner.run(self._helper_argv("wipe"), step_id="P12.3", timeout=30)
        return None if r.rc == 0 else StepOutcome("fail", r.stderr.strip())

    def _v_p12_3(self) -> StepOutcome:
        wiped = [d for d in ("pki", "secret", "sign", "keyroll") if (self.paths.demo_dir / d).exists()]
        if not wiped:
            return StepOutcome("pass", "pki, secret, sign, keyroll wiped; c2/ audit & state retained")
        return StepOutcome("fail", f"directories still present: {wiped}")

    # ---------- Step registry ----------

    def _build_steps(self) -> list[StepDef]:
        return [
            # P0 Host preflight
            StepDef("P0.1", "P0", "Docker Engine version", "none", "Engine >= 26", None, self._v_p0_1, idempotent=False),
            StepDef("P0.2", "P0", "Docker Compose version", "none", "Compose >= 2.24", None, self._v_p0_2, idempotent=False),
            StepDef("P0.3", "P0", "WireGuard kernel module", "none", "/sys/module/wireguard present", None, self._v_p0_3, idempotent=False),
            StepDef("P0.4", "P0", "GPU / render group", "none", "/dev/dri/renderD128 & render GID (or CPU WARN)", None, self._v_p0_4, idempotent=False),
            StepDef("P0.5", "P0", "Disk space", "none", ">= 20 GB free", None, self._v_p0_5, idempotent=False),
            StepDef("P0.6", "P0", "C2 port free", "none", "127.0.0.1:8765 bindable", None, self._v_p0_6, idempotent=False),
            StepDef("P0.7", "P0", "WAN subnet check", "none", "no overlap with 172.31.77.0/24", None, self._v_p0_7, idempotent=False),
            StepDef("P0.8", "P0", "Python version", "none", "Python >= 3.11", None, self._v_p0_8, idempotent=False),

            # P1 Images
            StepDef("P1.1", "P1", "Build core images", "build 7 wallfacer images", "all 7 IDs in state.json", self._a_p1_1, self._v_p1_1),
            StepDef("P1.2", "P1", "Build c2-probe image", "build wallfacer/c2-probe", "stdlib import rc=0", self._a_p1_2, self._v_p1_2),
            StepDef("P1.3", "P1", "OpenSSL 3.5 check", "none", "OpenSSL 3.5. prefix", None, self._v_p1_3, idempotent=False),
            StepDef("P1.4", "P1", "Rosenpass version", "none", "matches ROSENPASS_VERSION", None, self._v_p1_4, idempotent=False),
            StepDef("P1.5", "P1", "llama-server version", "none", "matches LLAMA_CPP_REF", None, self._v_p1_5, idempotent=False),
            StepDef("P1.6", "P1", "Image drift check", "none", "IDs match state.json", None, self._v_p1_6, idempotent=False),

            # P2 Demo PKI and ceremony
            StepDef("P2.1", "P2", "Initialize runtime-demo tree", "$HELPER mkdirs", "pki/ stat 10001 700", self._a_p2_1, self._v_p2_1),
            StepDef("P2.2", "P2", "SLH Cold Root A", "wf-ca init-root", "SLH-DSA-SHA2-256s, mode 400", self._a_p2_2, self._v_p2_2),
            StepDef("P2.3", "P2", "ML-DSA Bridge Root B", "wf-ca init-bridge-root", "ML-DSA-87", self._a_p2_3, self._v_p2_3),
            StepDef("P2.4", "P2", "Enclave TLS Int CA", "wf-ca init-tls", "openssl verify OK", self._a_p2_4, self._v_p2_4),
            StepDef("P2.5", "P2", "Dual signing keys", "wf-ca signing-key artifact & overlay", "4 dual-family keypairs", self._a_p2_5, self._v_p2_5),
            StepDef("P2.6", "P2", "Record trust fingerprints", "wf-ca fingerprint (6x)", "6x 64-hex in state.json", None, self._v_p2_6, idempotent=False),
            StepDef("P2.7", "P2", "Publish trust anchors", "$HELPER publish-trust", "copies match P2.6", self._a_p2_7, self._v_p2_7),
            StepDef("P2.8", "P2", "Ceremony sheet & decode", "wf-keyroll ceremony + decode", "both artifact keys match", self._a_p2_8, self._v_p2_8),

            # P3 Node keys and virtual paper relay
            StepDef("P3.1", "P3", "Generate node-a keys", "rp genkey + pubkey node-a", "pqsk 13608B, pqpk 524160B", lambda: self._gen_node_keys("node-a", "P3.1"), lambda: self._verify_node_keys("node-a", "P3.1")),
            StepDef("P3.2", "P3", "Generate node-b keys", "rp genkey + pubkey node-b", "pqsk 13608B, pqpk 524160B", lambda: self._gen_node_keys("node-b", "P3.2"), lambda: self._verify_node_keys("node-b", "P3.2")),
            StepDef("P3.3", "P3", "Pin NODE_A_PQSK_SHA3", "$HELPER hash-pqsk node-a", "64-hex in state & demo.env", None, self._v_p3_3, idempotent=False),
            StepDef("P3.4", "P3", "Seal node-b pqsk to PDF", "wf-keyroll encode --seal", "node-b-pqsk.pdf created", self._a_p3_4, self._v_p3_4),
            StepDef("P3.5", "P3", "Stash original node-b pqsk", "$HELPER stash-pqsk node-b", "pqsk absent from rosenpass/", self._a_p3_5, self._v_p3_5),
            StepDef("P3.6", "P3", "Verify paper QR PDF", "wf-keyroll verify", "all frames read, hash match", None, self._v_p3_6, idempotent=False),
            StepDef("P3.7", "P3", "Decode node-b pqsk", "wf-keyroll decode --write-checksum", "byte-identical, 0:600, checksum", self._a_p3_7, self._v_p3_7),
            StepDef("P3.8", "P3", "Wrong-passphrase refusal", "wf-keyroll decode wrong pass", "non-zero, no file written", None, self._v_p3_8, idempotent=False),

            # P4 Peer bundles
            StepDef("P4.1", "P4", "Build node-a bundle", "$HELPER bundle node-a 1", "SERIAL, peers.conf, node-b keys", lambda: self._a_p4_bundle("node-a", 1, "node-b - 10.77.0.2/32", "P4.1"), lambda: self._v_p4_bundle("node-a", "node-b", "P4.1")),
            StepDef("P4.2", "P4", "Build node-b bundle", "$HELPER bundle node-b 1", "SERIAL, peers.conf, node-a keys", lambda: self._a_p4_bundle("node-b", 1, "node-a 172.31.77.10:9999 10.77.0.1/32", "P4.2"), lambda: self._v_p4_bundle("node-b", "node-a", "P4.2")),
            StepDef("P4.3", "P4", "Sign & verify bundles (dual-and)", "wf-sign --role bundle", "wf-verify dual-and rc=0", self._a_p4_3, lambda: self._v_p4_verify("dual-and", "P4.3")),
            StepDef("P4.4", "P4", "Verify bundles (hash-only)", "none", "wf-verify hash-only rc=0", None, lambda: self._v_p4_verify("hash-only", "P4.4"), idempotent=False),
            StepDef("P4.5", "P4", "Chown bundles to 0:0", "$HELPER own-bundles", "covered by P6 gate", self._a_p4_5, None, idempotent=False),

            # P5 Model and gatekeeper policy
            StepDef("P5.1", "P5", "Verify inbox GGUF SHA-256", "none", "matches upstream SHA-256", None, self._v_p5_1, idempotent=False),
            StepDef("P5.2", "P5", "Stage model & metadata", "$HELPER stage-model", "single .gguf + model.meta", self._a_p5_2, self._v_p5_2),
            StepDef("P5.3", "P5", "Sign & verify model", "wf-sign --role gguf", "wf-verify dual-and rc=0", self._a_p5_3, self._v_p5_3),
            StepDef("P5.4", "P5", "Stage & sign policy", "$HELPER stage-policy + wf-sign", "wf-verify config rc=0", self._a_p5_4, self._v_p5_4),

            # P6 Readability gate
            StepDef("P6.1", "P6", "Readability: node-a", "gateway container test -r", "all inputs readable", None, lambda: self._v_p6_gateway("node-a", [], "P6.1"), idempotent=False),
            StepDef("P6.2", "P6", "Readability: node-b", "gateway container test -r", "all inputs + pqsk.sha3_256 readable", None, lambda: self._v_p6_gateway("node-b", ["/secret/pqsk.sha3_256"], "P6.2"), idempotent=False),
            StepDef("P6.3", "P6", "Readability: inference", "inference container test -r", "model & trust readable", None, self._v_p6_3, idempotent=False),
            StepDef("P6.4", "P6", "Readability: gatekeeper", "gatekeeper container test -r", "policy & trust readable", None, self._v_p6_4, idempotent=False),
            StepDef("P6.5", "P6", "Compose hardening gate", "$DC config --format json", "read_only, cap_drop ALL, no ports", None, self._v_p6_5, idempotent=False),

            # P7 Start the enclave
            StepDef("P7.1", "P7", "Start inference", "$DC up -d inference", "verified log + /health 200", self._a_p7_1, self._v_p7_1, idempotent=False),
            StepDef("P7.2", "P7", "Start gatekeeper", "$DC up -d gatekeeper", "/healthz 200 (or 503 WARN)", self._a_p7_2, self._v_p7_2, idempotent=False),
            StepDef("P7.3", "P7", "Gatekeeper model list", "GET /v1/models", "200 with model listed", None, self._v_p7_3, idempotent=False),
            StepDef("P7.4", "P7", "Start node-a & door-a", "$DC up -d node-a door-a", "bundle, pqsk verified, holddown ON", self._a_p7_4, lambda: self._v_p7_gateway_logs("node-a", "radio", "P7.4"), idempotent=False),
            StepDef("P7.5", "P7", "Verify node-a interfaces", "ip -o -4 addr show", "eth0=172.31.77.10, rosenpass0=10.77.0.1/24", None, self._v_p7_5, idempotent=False),
            StepDef("P7.6", "P7", "Verify node-a nft holddown", "nft list chain holddown_in", "drop rule present", None, self._v_p7_6, idempotent=False),
            StepDef("P7.7", "P7", "Start node-b & probe-wan", "$DC up -d node-b probe-wan", "bundle, pqsk verified (paper-qr), holddown ON", self._a_p7_7, lambda: self._v_p7_gateway_logs("node-b", "paper-qr", "P7.7"), idempotent=False),

            # P8 Dark perimeter scan
            StepDef("P8.1", "P8", "WAN scan node-a:8443", "probe-wan TCP 172.31.77.10:8443", "timeout (no RST/SYN-ACK)", None, self._v_p8_1, idempotent=False),
            StepDef("P8.2", "P8", "WAN scan node-a:22,80,8080", "probe-wan TCP 22,80,8080", "all time out", None, self._v_p8_2, idempotent=False),
            StepDef("P8.3", "P8", "WAN scan node-b:8443", "probe-wan TCP 172.31.77.20:8443", "timeout", None, self._v_p8_3, idempotent=False),
            StepDef("P8.4", "P8", "Pre-settle tunnel refusal", "node-b TCP 10.77.0.1:8443", "fails (holddown active)", None, self._v_p8_4, idempotent=False),

            # P9 Tunnel and hold-down release
            StepDef("P9.1", "P9", "WireGuard handshake", "wg show latest-handshakes", "non-zero on both nodes (<60s)", None, self._v_p9_1, idempotent=False),
            StepDef("P9.2", "P9", "Rosenpass PSK present", "hashed PSK on both nodes", "present on both nodes (<60s)", None, self._v_p9_2, idempotent=False),
            StepDef("P9.3", "P9", "Settle countdown", "180s settle timer", "visible and decreasing", None, self._v_p9_3, idempotent=False),
            StepDef("P9.4", "P9", "Hold-down release", "holddown OFF & empty chain", "released within 240s", None, self._v_p9_4, idempotent=False),
            StepDef("P9.5", "P9", "PSK rotation observed", "PSK hash changes", "rotated on both nodes (<180s)", None, self._v_p9_5, idempotent=False),

            # P10 Initiate connection
            StepDef("P10.1", "P10", "WG transfer baseline", "wg show transfer", "baseline stored", None, self._v_p10_1, idempotent=False),
            StepDef("P10.2", "P10", "Tunnel TCP connect", "node-b TCP 10.77.0.1:8443", "connected < 1s", None, self._v_p10_2, idempotent=False),
            StepDef("P10.3", "P10", "Gatekeeper health & models", "GET /healthz & /v1/models", "200/503 and 200", None, self._v_p10_3, idempotent=False),
            StepDef("P10.4", "P10", "End-to-end chat inference", "POST /v1/chat/completions", "200 & non-empty reply", None, self._v_p10_4, idempotent=False),
            StepDef("P10.5", "P10", "Digest correlation", "match gatekeeper log", "allow event with matching digest", None, self._v_p10_5, idempotent=False),
            StepDef("P10.6", "P10", "WG transfer delta", "wg show transfer delta", "rx/tx growth on both nodes", None, self._v_p10_6, idempotent=False),
            StepDef("P10.7", "P10", "Record probe card", "save last_probe", "timeline recorded in state.json", None, self._v_p10_7, idempotent=False),

            # P11 Fail-closed tests
            StepDef("P11.1", "P11", "Firewall Base64 block", "POST 256 random Base64", "403 reason=firewall + digest", None, self._v_p11_1, idempotent=False),
            StepDef("P11.2", "P11", "Disallowed tool deny", "POST tool-call rm_rf", "deny tool_not_allowed", None, self._v_p11_2, idempotent=False),
            StepDef("P11.3", "P11", "Consequential tool gate", "POST tool-call delete_file", "approval_required (if Merlin)", None, self._v_p11_3, idempotent=False),
            StepDef("P11.4", "P11", "Tampered model refusal", "tamper-copy model + wf-verify", "refused, live untouched", None, lambda: self._run_tamper_test("model", "gguf", "model", "artifact", "P11.4"), idempotent=False),
            StepDef("P11.5", "P11", "Tampered policy refusal", "tamper-copy policy + wf-verify", "refused, live untouched", None, lambda: self._run_tamper_test("policy", "config", "policy/policy.json", "artifact", "P11.5", ["--sig", "/tamper/policy/policy.json.wfsig2"]), idempotent=False),
            StepDef("P11.6", "P11", "Tampered bundle refusal", "tamper-copy bundle + wf-verify", "refused, live untouched", None, lambda: self._run_tamper_test("bundle", "bundle", "bundle", "overlay", "P11.6"), idempotent=False),
            StepDef("P11.7", "P11", "Bundle rollback refusal", "SERIAL=0 restart + restore SERIAL=2", "rollback refused, restarts rise", None, self._v_p11_7, idempotent=False, confirm_required=True),
            StepDef("P11.8", "P11", "Stale PSK holddown", "pause node-b >300s + unpause", "holddown ON (stale) + recovery", None, self._v_p11_8, idempotent=False, confirm_required=True),

            # P12 Teardown
            StepDef("P12.1", "P12", "Stop stack", "$DC down", "no wf-demo containers", self._a_p12_1, self._v_p12_1, idempotent=False),
            StepDef("P12.2", "P12", "Remove volumes", "$DC down -v", "node state volumes gone", self._a_p12_2, self._v_p12_2, idempotent=False, confirm_required=True),
            StepDef("P12.3", "P12", "Wipe demo keys", "$HELPER wipe", "only c2/ retained", self._a_p12_3, self._v_p12_3, idempotent=False, confirm_required=True),
        ]
