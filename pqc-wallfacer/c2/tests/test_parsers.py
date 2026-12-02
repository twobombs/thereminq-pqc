"""Section 9: Parser tests with recorded outputs replayed through collectors."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

C2_DIR = Path(__file__).resolve().parent.parent
if str(C2_DIR) not in sys.path:
    sys.path.insert(0, str(C2_DIR))

from wfc2.collectors import (
    TelemetryCollector,
    parse_container_inspect,
    parse_gatekeeper_logs,
    parse_gateway_logs,
    parse_inference_logs,
    parse_manifest_gguf_sha3,
    parse_merged_logs,
    parse_nft_holddown,
    parse_wg_handshakes,
    parse_wg_psk_hashes,
    parse_wg_transfer,
    short_peer_id,
)
from wfc2.paths import C2Paths
from wfc2.runner import CommandRunner
from wfc2.state import StateStore

FAKE_WG_PEER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg="


class TestParsers(unittest.TestCase):
    def test_container_inspect(self) -> None:
        self.assertEqual(parse_container_inspect("running 2\n"), {"status": "running", "restart_count": 2})
        self.assertEqual(parse_container_inspect(""), {"status": "absent", "restart_count": 0})

    def test_wg_handshakes_hashes_peer_key(self) -> None:
        raw = f"{FAKE_WG_PEER}\t1700000100\n"
        out = parse_wg_handshakes(raw, now=1700000142)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["peer"], short_peer_id(FAKE_WG_PEER))
        self.assertNotIn(FAKE_WG_PEER, out[0]["peer"])
        self.assertEqual(out[0]["handshake_ts"], 1700000100)
        self.assertEqual(out[0]["age_s"], 42)

    def test_wg_psk_hashes(self) -> None:
        raw = "a1b2c3d4e5f6 present 0123456789abcdef\n998877665544 none -\n"
        out = parse_wg_psk_hashes(raw)
        self.assertEqual(out, [
            {"peer": "a1b2c3d4e5f6", "psk_present": True, "psk_hash": "0123456789abcdef"},
            {"peer": "998877665544", "psk_present": False, "psk_hash": None},
        ])

    def test_wg_transfer(self) -> None:
        raw = f"{FAKE_WG_PEER}\t123456\t654321\n"
        out = parse_wg_transfer(raw)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["rx_bytes"], 123456)
        self.assertEqual(out[0]["tx_bytes"], 654321)
        self.assertNotIn(FAKE_WG_PEER, out[0]["peer"])

    def test_nft_holddown_on_and_off(self) -> None:
        nft_on = (
            "table inet wallfacer {\n"
            "\tchain holddown_in {\n"
            "\t\ttype filter hook input priority filter - 10; policy accept;\n"
            "\t\tiifname \"rosenpass0\" drop\n"
            "\t}\n"
            "}\n"
        )
        nft_off = (
            "table inet wallfacer {\n"
            "\tchain holddown_in {\n"
            "\t\ttype filter hook input priority filter - 10; policy accept;\n"
            "\t}\n"
            "}\n"
        )
        self.assertTrue(parse_nft_holddown(nft_on)["holddown_on"])
        self.assertFalse(parse_nft_holddown(nft_off)["holddown_on"])

    def test_gateway_logs(self) -> None:
        logs = "\n".join([
            "2026-12-01T00:00:01Z gateway PQC private key verified (relay=paper-qr, SHA3-256=ABCDEF0123456789...)",
            "2026-12-01T00:00:02Z gateway holddown ON (startup)",
            "2026-12-01T00:00:03Z gateway bundle serial=1 peers=1",
            "2026-12-01T00:03:05Z gateway holddown OFF (all peers on Rosenpass PSK for >= 180s)",
        ])
        parsed = parse_gateway_logs(logs)
        self.assertEqual(parsed["bundle_serial"], 1)
        self.assertEqual(parsed["peer_count"], 1)
        self.assertEqual(parsed["key_relay"], "paper-qr")
        self.assertTrue(parsed["pqsk_verified"])
        self.assertEqual(parsed["pqsk_sha3_prefix"], "ABCDEF0123456789")
        self.assertFalse(parsed["holddown_on"])

    def test_gatekeeper_logs(self) -> None:
        logs = "\n".join([
            '{"route":"startup","merlin":false,"merlin_error":"ModuleNotFoundError","tools":["read_file"],"threshold":0.5,"output_mode":"block","ts":"2026-12-01T00:00:01Z"}',
            '{"route":"chat","input":"11223344556677889900aabb","decision":"allow","ts":"2026-12-01T00:01:00Z"}',
            '{"route":"chat","input":"ffeeddccbbaa998877665544","decision":"deny","reason":"firewall","ts":"2026-12-01T00:01:05Z"}',
            '{"route":"tool-call","tool":"rm_rf","input":"000011112222333344445555","decision":"deny","reason":"tool_not_allowed","ts":"2026-12-01T00:01:10Z"}',
        ])
        parsed = parse_gatekeeper_logs(logs)
        self.assertEqual(parsed["total"], 3)
        self.assertEqual(parsed["by_route"], {"chat": 2, "tool-call": 1})
        self.assertEqual(parsed["by_decision"]["allow"], 1)
        self.assertEqual(parsed["by_decision"]["deny"], 2)
        self.assertEqual(parsed["deny_reasons"], {"firewall": 1, "tool_not_allowed": 1})
        self.assertFalse(parsed["startup"]["merlin"])

    def test_inference_logs_and_manifest(self) -> None:
        log = "inference: verified in 1432ms (policy=dual-and); serving qwen2.5-0.5b-q4.gguf (Qwen2.5 0.5B Instruct)"
        parsed = parse_inference_logs(log)
        self.assertTrue(parsed["verified"])
        self.assertEqual(parsed["verify_ms"], 1432)
        self.assertEqual(parsed["verify_policy"], "dual-and")
        self.assertEqual(parsed["model_file"], "qwen2.5-0.5b-q4.gguf")
        self.assertEqual(parsed["model_name"], "Qwen2.5 0.5B Instruct")

        manifest = (
            "format=wf-dual-sig-v2\n"
            f"file=qwen2.5-0.5b-q4.gguf 400000000 {'A' * 64} {'B' * 128}\n"
        )
        self.assertEqual(parse_manifest_gguf_sha3(manifest), "A" * 16)

    def test_merged_logs_sorting_and_levels(self) -> None:
        raw = (
            "node-a-1  | 2026-12-01T00:00:05Z gateway holddown ON (startup)\n"
            "gatekeeper-1 | 2026-12-01T00:00:02Z {\"route\":\"chat\",\"decision\": \"deny\"}\n"
        )
        events = parse_merged_logs(raw)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["service"], "gatekeeper-1")
        self.assertEqual(events[0]["level"], "error")
        self.assertEqual(events[1]["service"], "node-a-1")
        self.assertEqual(events[1]["level"], "warn")

    def test_psk_rotation_and_settle_countdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = C2Paths.from_default(Path(td))
            runner = CommandRunner(paths.audit_file)
            state = StateStore(paths.state_file, paths.demo_env_file)
            col = TelemetryCollector(paths, runner, state)

            # First PSK appears at t=1000
            psks1, rem1 = col._update_node_psk_tracking(
                "node-a",
                [{"peer": "a1b2c3d4e5f6", "psk_present": True, "psk_hash": "1111111111111111"}],
                1,
                1000.0,
            )
            self.assertEqual(rem1, 180)
            self.assertEqual(psks1[0]["rotations"], 0)

            # At t=1120, PSK rotates
            psks2, rem2 = col._update_node_psk_tracking(
                "node-a",
                [{"peer": "a1b2c3d4e5f6", "psk_present": True, "psk_hash": "2222222222222222"}],
                1,
                1120.0,
            )
            self.assertEqual(rem2, 60)
            self.assertEqual(psks2[0]["rotations"], 1)


if __name__ == "__main__":
    unittest.main()
