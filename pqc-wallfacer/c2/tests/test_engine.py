"""Section 9: Step engine tests (stop-on-fail, idempotent pass (kept), R4 guard, P6.5 compose check)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Mapping, Sequence

C2_DIR = Path(__file__).resolve().parent.parent
if str(C2_DIR) not in sys.path:
    sys.path.insert(0, str(C2_DIR))

from wfc2.paths import C2Paths
from wfc2.runner import CommandRunner, RunResult, sha3_256_hex
from wfc2.state import StateStore, validate_psk_settle
from wfc2.steps import StepDef, StepEngine, StepOutcome, check_compose_hardening


class FakeRunner(CommandRunner):
    """Scripted runner returning deterministic rc/stdout/stderr per command prefix."""

    def __init__(self, audit_file: Path, responses: dict[tuple[str, ...], tuple[int, str, str]]) -> None:
        super().__init__(audit_file)
        self._responses = responses
        self.calls: list[tuple[str, ...]] = []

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
        cmd = tuple(argv)
        self.calls.append(cmd)
        rc, out, err = 1, "", f"unscripted command: {cmd}"
        for prefix, resp in self._responses.items():
            if cmd[: len(prefix)] == prefix:
                rc, out, err = resp
                break
        res = RunResult(
            argv=cmd,
            rc=rc,
            stdout=out,
            stderr=err,
            duration_s=0.01,
            stdout_sha3_256=sha3_256_hex(out),
            stderr_sha3_256=sha3_256_hex(err),
        )
        if record_audit and self._audit_file is not None:
            self._append_audit(step_id, cmd, res, self._get_secrets())
        return res


class TestStepEngine(unittest.TestCase):
    def test_stops_at_first_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            runner = FakeRunner(
                paths.audit_file,
                {
                    ("docker", "version"): (0, "27.1.0\n", ""),
                    ("docker", "compose", "version"): (0, "2.20.0\n", ""),  # fails < 2.24
                },
            )
            state = StateStore(paths.state_file, paths.demo_env_file)
            engine = StepEngine(paths, runner, state)
            report = engine.run_steps(["P0.1", "P0.2", "P0.8"], stop_on_fail=True)
            self.assertFalse(report["ok"])
            self.assertEqual(report["failed_step"], "P0.2")
            self.assertEqual([r["id"] for r in report["results"]], ["P0.1", "P0.2"])
            self.assertEqual(report["results"][0]["state"], "pass")
            self.assertEqual(report["results"][1]["state"], "fail")

    def test_idempotent_pass_kept(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            runner = CommandRunner(paths.audit_file)
            state = StateStore(paths.state_file, paths.demo_env_file)
            engine = StepEngine(paths, runner, state)

            created = {"ready": False, "action_runs": 0}

            def act() -> StepOutcome | None:
                created["action_runs"] += 1
                created["ready"] = True
                return None

            def ver() -> StepOutcome:
                return StepOutcome("pass", "artifact present") if created["ready"] else StepOutcome("fail", "missing")

            sdef = StepDef("T.1", "T", "Test idempotent", "create", "present", act, ver, idempotent=True)
            engine.steps.append(sdef)
            engine._by_id["T.1"] = sdef

            r1 = engine.run_step("T.1")
            self.assertEqual(r1["state"], "pass")
            self.assertFalse(r1["kept"])
            self.assertEqual(created["action_runs"], 1)

            r2 = engine.run_step("T.1")
            self.assertEqual(r2["state"], "pass")
            self.assertTrue(r2["kept"])
            self.assertIn("pass (kept)", r2["evidence"])
            self.assertEqual(created["action_runs"], 1)

    def test_r4_psk_settle_refuses_below_180(self) -> None:
        self.assertEqual(validate_psk_settle(180), 180)
        self.assertEqual(validate_psk_settle(240), 240)
        with self.assertRaises(ValueError):
            validate_psk_settle(179)
        with self.assertRaises(ValueError):
            validate_psk_settle(0)

    def test_cpu_only_write_demo_env_sets_render_gid_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            state = StateStore(paths.state_file, paths.demo_env_file)
            env_path = state.write_demo_env(cpu_only=True)
            assert env_path is not None
            text = env_path.read_text(encoding="utf-8")
            self.assertIn("RENDER_GID=0\n", text)
            self.assertIn("WF_GPU_LAYERS=0\n", text)

    def test_p6_5_compose_hardening_validator(self) -> None:
        good = {
            "services": {
                "inference": {"read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]},
                "node-a": {"read_only": True, "cap_drop": ["ALL"], "cap_add": ["NET_ADMIN"], "security_opt": ["no-new-privileges:true"]},
            }
        }
        ok, errs = check_compose_hardening(good)
        self.assertTrue(ok, errs)

        bad_ports = {
            "services": {
                "door-a": {
                    "read_only": True,
                    "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"],
                    "ports": [{"published": "8443", "target": 8443}],
                }
            }
        }
        ok2, errs2 = check_compose_hardening(bad_ports)
        self.assertFalse(ok2)
        self.assertTrue(any("ports" in e for e in errs2))

    def test_real_compose_demo_yaml_passes_p6_5(self) -> None:
        paths = C2Paths.from_default()
        env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "RENDER_GID": "109",
            "NODE_A_PQSK_SHA3": "A" * 64,
        }
        proc = subprocess.run(
            [
                "docker", "compose",
                "-f", str(paths.compose_file),
                "--project-directory", str(paths.infra_dir),
                "config", "--format", "json",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            self.skipTest(f"docker compose unavailable: {proc.stderr.strip()}")
        cfg = json.loads(proc.stdout)
        ok, errs = check_compose_hardening(cfg)
        self.assertTrue(ok, f"compose.demo.yaml failed P6.5 hardening: {errs}")


if __name__ == "__main__":
    unittest.main()
