"""Regression tests for review findings 1-8: DAC permissions, user/owner matrix, P9/P10/P11.7, P0.6, and collector accumulator."""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Mapping, Sequence

C2_DIR = Path(__file__).resolve().parent.parent
if str(C2_DIR) not in sys.path:
    sys.path.insert(0, str(C2_DIR))

from wfc2.collectors import GatekeeperAccumulator, is_door_stale, parse_container_inspect
from wfc2.paths import C2Paths
from wfc2.runner import CommandRunner, RunResult, sha3_256_hex
from wfc2.state import StateStore
from wfc2.steps import StepEngine


# Expected directory ownership & mode matrix created by fs-helper.sh `cmd_mkdirs`
# Format: relative_path_under_demo -> (owner_uid, mode_octal)
MKDIRS_MODEL: dict[str, tuple[int, int]] = {
    "pki": (10001, 0o700),
    "trust": (0, 0o755),
    "secret": (0, 0o700),
    "secret/node-a": (0, 0o700),
    "secret/node-b": (0, 0o700),
    "secret/node-b/original": (0, 0o700),
    "pub": (0, 0o755),
    "sign": (10001, 0o755),
    "sign/node-a": (10001, 0o755),
    "sign/node-a/bundle": (10001, 0o755),
    "sign/node-b": (10001, 0o755),
    "sign/node-b/bundle": (10001, 0o755),
    "keyroll": (10001, 0o755),
    "keyroll/relay": (0, 0o700),
    "models": (10001, 0o755),
    "models/current": (10001, 0o755),
    "policy": (10001, 0o755),
    "tamper": (10001, 0o755),
    "c2": (os.getuid(), 0o755),
}


def _can_dac_access(uid: int, owner_uid: int, mode: int, *, need_write: bool, has_dac_override: bool) -> bool:
    """Simulate Linux DAC check for a container process (even uid 0 needs DAC_OVERRIDE if not owner!)."""
    if has_dac_override:
        return True
    if uid == owner_uid:
        bits = (mode >> 6) & 0o7
    else:
        bits = mode & 0o7
    req = 0o7 if need_write else 0o5  # rwx for dir write, rx for dir read/traverse
    return (bits & req) == req


def _parse_docker_run(argv: Sequence[str], demo_dir: Path) -> dict[str, Any]:
    """Extract uid, caps, and bind mounts from a `docker run` argv."""
    uid = 10001  # default wallfacer/base USER wf
    caps_dropped_all = False
    caps_added: set[str] = set()
    mounts: list[tuple[str, str, bool]] = []  # (rel_under_demo_or_abs, container_path, readonly)
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--user" and i + 1 < len(argv):
            uid = int(argv[i + 1].split(":")[0])
            i += 2
            continue
        if tok == "--cap-drop" and i + 1 < len(argv):
            if argv[i + 1].upper() == "ALL":
                caps_dropped_all = True
            i += 2
            continue
        if tok == "--cap-add" and i + 1 < len(argv):
            caps_added.add(argv[i + 1].upper())
            i += 2
            continue
        if tok == "-v" and i + 1 < len(argv):
            spec = argv[i + 1]
            parts = spec.split(":")
            host_p = Path(parts[0])
            cont_p = parts[1] if len(parts) >= 2 else ""
            ro = len(parts) >= 3 and "ro" in parts[2].split(",")
            try:
                rel = str(host_p.relative_to(demo_dir))
            except ValueError:
                rel = str(host_p)
            mounts.append((rel, cont_p, ro))
            i += 2
            continue
        i += 1
    has_dac = (not caps_dropped_all and uid == 0) or ("DAC_OVERRIDE" in caps_added)
    return {"uid": uid, "has_dac_override": has_dac, "mounts": mounts}


class RecordingRunner(CommandRunner):
    """Records all docker commands and returns scripted success for P2/P3/P9/P10/P11.7."""

    def __init__(self, audit_file: Path, handler) -> None:
        super().__init__(audit_file)
        self._handler = handler
        self.calls: list[tuple[str, tuple[str, ...]]] = []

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
        self.calls.append((step_id, cmd))
        rc, out, err = self._handler(step_id, cmd)
        return RunResult(
            argv=cmd,
            rc=rc,
            stdout=out,
            stderr=err,
            duration_s=0.01,
            stdout_sha3_256=sha3_256_hex(out),
            stderr_sha3_256=sha3_256_hex(err),
        )


class TestReviewFindings(unittest.TestCase):
    def test_finding_1_fs_helper_does_not_precreate_rp_dirs(self) -> None:
        """Finding 1: fs-helper.sh cmd_mkdirs must NOT pre-create secret/<node>/rosenpass or pub/<node>."""
        helper = (C2_DIR / "helpers" / "fs-helper.sh").read_text(encoding="utf-8")
        m = re.search(r"cmd_mkdirs\(\)\s*\{(.*?)\n\}", helper, re.DOTALL)
        self.assertIsNotNone(m)
        body = m.group(1)
        self.assertNotIn("secret/node-a/rosenpass", body)
        self.assertNotIn("secret/node-b/rosenpass", body)
        self.assertNotIn("pub/node-a", body)
        self.assertNotIn("pub/node-b", body)
        self.assertIn("keyroll/relay", body)
        self.assertNotIn('"$DEMO/inbox"', body)
        self.assertNotIn('"$DEMO/c2"', body)

    def test_findings_1_2_3_7_dac_permissions_across_p2_and_p3(self) -> None:
        """Simulate Linux DAC (uid, mode, no CAP_DAC_OVERRIDE) for every docker run in P2.1, P2.8, P3.1-P3.8, P4.1."""
        with tempfile.TemporaryDirectory() as td:
            demo = Path(td)
            paths = C2Paths.from_default(demo)
            state = StateStore(paths.state_file, paths.demo_env_file)
            state.set("fingerprints", {"artifact_slh": "A" * 64, "artifact_mldsa": "B" * 64})
            state.set("node_b_pqsk_sha3", "C" * 64)

            # Item d: real wf-ceremony-v2 JSON layout from wallfacer_paper_keyroll.py
            ceremony_json = json.dumps({
                "format": "wf-ceremony-v2",
                "node": "DEMO-ENCLAVE",
                "cold_root_a": {"sha3_256": "1" * 64},
                "cold_root_b": {"sha3_256": "2" * 64},
                "artifact_slh_pub": {"kid": "11223344", "sha3_256": "A" * 64},
                "artifact_mldsa_pub": {"kid": "55667788", "sha3_256": "B" * 64},
            })

            def handler(step_id: str, cmd: tuple[str, ...]) -> tuple[int, str, str]:
                if "/h/fs-helper.sh" in cmd:
                    sub = cmd[cmd.index("/h/fs-helper.sh") + 1]
                    if sub == "read-ceremony":
                        return 0, ceremony_json, ""
                    if sub == "stat-relay-pdf":
                        return 0, "45000 0 600\n", ""
                    if sub == "hash-pqsk":
                        return 0, "C" * 64 + "\n", ""
                    if sub == "stat-node-keys":
                        return 0, "pqsk 13608 0 600\npqpk 524160 0 644\n", ""
                    return 0, "ok\n", ""
                if step_id == "P3.8":
                    return 1, "", "wrong passphrase"
                return 0, "ok\n", ""

            runner = RecordingRunner(paths.audit_file, handler)
            engine = StepEngine(paths, runner, state)

            # Finding 7 & Item b: P2.1 creates inbox/ and c2/ as host user before helper runs
            self.assertIsNone(engine._a_p2_1())
            self.assertTrue((demo / "inbox").is_dir())
            self.assertEqual((demo / "inbox").stat().st_uid, os.getuid())
            self.assertTrue((demo / "c2").is_dir())
            self.assertEqual((demo / "c2").stat().st_uid, os.getuid())

            # Finding 3 & Item d: P2.8 verify reads ceremony.json via fs-helper and parses artifact_slh_pub/mldsa_pub KIDs
            res_p28 = engine._v_p2_8()
            self.assertEqual(res_p28.state, "pass", res_p28.evidence)
            decode_kids = [
                cmd[cmd.index("--kid") + 1]
                for sid, cmd in runner.calls
                if sid == "P2.8" and "--kid" in cmd
            ]
            self.assertEqual(decode_kids, ["11223344", "55667788"])

            # Finding 1: P3.1 genkey/pubkey mounts parents secret/node-a and pub (not pub/node-a)
            self.assertIsNone(engine._gen_node_keys("node-a", "P3.1"))

            # Finding 2: P3.4, P3.6, P3.7, P3.8 run with root-owned keyroll/relay and readable pass file
            self.assertIsNone(engine._a_p3_4())
            self.assertEqual(engine._v_p3_4().state, "pass")
            self.assertEqual(engine._v_p3_6().state, "pass")
            self.assertIsNone(engine._a_p3_7())
            self.assertEqual(engine._v_p3_8().state, "pass")

            # Item a: P4.1 verifies bundle keys byte-for-byte via verify-bundle
            self.assertEqual(engine._v_p4_bundle("node-a", "node-b", "P4.1").state, "pass")
            self.assertTrue(
                any("/h/fs-helper.sh" in cmd and "verify-bundle" in cmd for sid, cmd in runner.calls if sid == "P4.1")
            )

            # Verify Linux DAC access for EVERY docker run call recorded
            for step_id, cmd in runner.calls:
                if cmd[:2] != ("docker", "run"):
                    continue
                info = _parse_docker_run(cmd, demo)
                for rel, cont_p, ro in info["mounts"]:
                    if rel in MKDIRS_MODEL:
                        owner_uid, mode = MKDIRS_MODEL[rel]
                        ok = _can_dac_access(
                            info["uid"],
                            owner_uid,
                            mode,
                            need_write=(not ro),
                            has_dac_override=info["has_dac_override"],
                        )
                        self.assertTrue(
                            ok,
                            f"DAC violation in {step_id}: uid={info['uid']} dac={info['has_dac_override']} "
                            f"mounting {rel} (owner={owner_uid} mode={oct(mode)}) as {cont_p} ro={ro}",
                        )
                    # Finding 1: never bind-mount pub/node-a or pub/node-b directly (Docker would auto-create it)
                    self.assertNotIn(rel, ("pub/node-a", "pub/node-b"), f"{step_id} must mount pub/, not {rel}")

    def test_finding_4_p9_1_and_p10_2_handshake_behavior(self) -> None:
        """Finding 4: P9.1 passes when peer is configured (ts=0 before traffic); P10.2 verifies non-zero handshake."""
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            state = StateStore(paths.state_file, paths.demo_env_file)
            fake_peer = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg="

            def handler(step_id: str, cmd: tuple[str, ...]) -> tuple[int, str, str]:
                if "latest-handshakes" in cmd:
                    if step_id == "P9.1":
                        return 0, f"{fake_peer}\t0\n", ""
                    return 0, f"{fake_peer}\t1700000100\n", ""
                if "/probe.py" in cmd and "tcp" in cmd:
                    return 0, json.dumps({"ok": True, "status": "connected", "latency_ms": 12.3}), ""
                return 0, "", ""

            runner = RecordingRunner(paths.audit_file, handler)
            engine = StepEngine(paths, runner, state)
            r91 = engine._v_p9_1()
            self.assertEqual(r91.state, "pass", r91.evidence)
            r102 = engine._v_p10_2()
            self.assertEqual(r102.state, "pass", r102.evidence)

    def test_finding_5_door_a_stale_detection_and_p11_7_restart(self) -> None:
        """Finding 5 & Item c: is_door_stale compares parsed datetimes (even same-second); P11.7 restarts door-a."""
        na_old = parse_container_inspect("running 0 2026-12-02T01:00:00.123456789Z")
        da_ok = parse_container_inspect("running 0 2026-12-02T01:00:00.5Z")
        na_new = parse_container_inspect("running 1 2026-12-02T01:00:00.9Z")

        # 0.123456s < 0.5s < 0.9s (string compare would get .123456789Z vs .5Z wrong if lengths differed!)
        self.assertFalse(is_door_stale(na_old, da_ok))
        self.assertTrue(is_door_stale(na_new, da_ok))
        self.assertFalse(is_door_stale(
            parse_container_inspect("running 0 2026-12-02T01:00:00.12Z"),
            parse_container_inspect("running 0 2026-12-02T01:00:00.2Z"),
        ))

        # Check P11.7 restarts door-a after node-a
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            state = StateStore(paths.state_file, paths.demo_env_file)
            insp_calls = {"n": 0}

            def handler(_step_id: str, cmd: tuple[str, ...]) -> tuple[int, str, str]:
                if cmd[:2] == ("docker", "inspect"):
                    insp_calls["n"] += 1
                    return 0, ("running 0\n" if insp_calls["n"] == 1 else "running 1\n"), ""
                if cmd[:2] == ("docker", "logs"):
                    return 0, "FATAL bundle serial 0 older than accepted 1 (rollback refused)\n", ""
                return 0, "ok\n", ""

            runner = RecordingRunner(paths.audit_file, handler)
            engine = StepEngine(paths, runner, state)
            res = engine._v_p11_7()
            self.assertEqual(res.state, "pass", res.evidence)
            restarts = [cmd for _, cmd in runner.calls if cmd[:2] == ("docker", "restart")]
            self.assertEqual(
                restarts[-2:],
                [("docker", "restart", "wf-demo-node-a-1"), ("docker", "restart", "wf-demo-door-a-1")],
            )

    def test_finding_6_p0_6_skipped_in_server_mode(self) -> None:
        """Finding 6: P0.6 returns skipped when engine runs inside `wf_c2.py serve`."""
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            runner = CommandRunner(paths.audit_file)
            state = StateStore(paths.state_file, paths.demo_env_file)
            engine = StepEngine(paths, runner, state, in_server=True)
            out = engine._v_p0_6()
            self.assertEqual(out.state, "skipped")

    def test_finding_8_gatekeeper_accumulator_exceeds_300_lines(self) -> None:
        """Finding 8: GatekeeperAccumulator keeps running totals past 300 lines and deduplicates boundary timestamps."""
        acc = GatekeeperAccumulator()
        batch1 = "\n".join(
            json.dumps({"route": "chat", "decision": "allow", "input": f"id-{i:04d}", "ts": f"2026-12-02T01:00:{i // 10:02d}Z"})
            for i in range(250)
        )
        acc.ingest(batch1)
        self.assertEqual(acc.total, 250)

        # Re-ingest the last line (boundary overlap from `docker logs --since`) plus 200 new lines
        overlap_line = json.dumps({"route": "chat", "decision": "allow", "input": "id-0249", "ts": "2026-12-02T01:00:24Z"})
        batch2 = overlap_line + "\n" + "\n".join(
            json.dumps({"route": "chat", "decision": "deny", "reason": "firewall", "input": f"id-{250 + i:04d}", "ts": f"2026-12-02T01:01:{i // 10:02d}Z"})
            for i in range(200)
        )
        snap = acc.ingest(batch2)
        self.assertEqual(snap["total"], 450)
        self.assertEqual(snap["by_decision"]["allow"], 250)
        self.assertEqual(snap["by_decision"]["deny"], 200)
        self.assertEqual(snap["deny_reasons"]["firewall"], 200)


if __name__ == "__main__":
    unittest.main()
