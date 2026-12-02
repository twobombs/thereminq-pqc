#!/usr/bin/env python3
"""Wallfacer C2: single-glass command and control console & headless verifier.

Subcommands:
    preflight   Run P0 host preflight checks
    setup       Run P1..P6 (images, demo PKI, node keys/paper-QR, bundles, model/policy, readability)
    up          Run P7..P9 (start enclave, dark perimeter scan, tunnel & hold-down release)
    probe       Run P10 (operator connection test end-to-end)
    verify      Run P0..P11 (excluding confirm-only destructive tests)
    serve       Start the single-glass browser UI on 127.0.0.1:8765
    down        Run P12 teardown (--volumes, --wipe)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Ensure c2/ is on sys.path when invoked as `python3 c2/wf_c2.py`
_C2_DIR = Path(__file__).resolve().parent
if str(_C2_DIR) not in sys.path:
    sys.path.insert(0, str(_C2_DIR))

from wfc2.collectors import TelemetryCollector
from wfc2.paths import C2Paths
from wfc2.runner import CommandRunner
from wfc2.server import C2ServerContext, create_http_server, validate_bind_address
from wfc2.state import MIN_PSK_SETTLE_S, StateStore, validate_psk_settle
from wfc2.steps import StepEngine


def _print_step(step_id: str, data: dict[str, Any]) -> None:
    st = data.get("state", "")
    if st == "running":
        return
    tag = f"{st.upper()}"
    if data.get("kept"):
        tag = "PASS (KEPT)"
    dur = data.get("duration_s", 0.0)
    ev = data.get("evidence", "")
    print(f"[{tag:11s}] {step_id:6s} ({dur:5.2f}s) {ev}", flush=True)


def _build_runtime(args: argparse.Namespace) -> tuple[C2Paths, CommandRunner, StateStore, StepEngine]:
    demo_override = Path(args.demo_dir).resolve() if getattr(args, "demo_dir", None) else None
    paths = C2Paths.from_default(demo_override)
    runner = CommandRunner(paths.audit_file)
    state = StateStore(paths.state_file, paths.demo_env_file)
    if getattr(args, "psk_settle", None) is not None:
        state.set("psk_settle_s", validate_psk_settle(int(args.psk_settle)))
    in_server = getattr(args, "cmd", "") == "serve"
    engine = StepEngine(
        paths,
        runner,
        state,
        on_update=None if in_server else _print_step,
        cpu_only=bool(getattr(args, "cpu", False)),
        in_server=in_server,
    )
    return paths, runner, state, engine


def _write_json_report(path_str: str | None, report: dict[str, Any]) -> None:
    if not path_str:
        return
    out = Path(path_str)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def cmd_phases(args: argparse.Namespace, phases: tuple[str, ...]) -> int:
    _, _, _, engine = _build_runtime(args)
    step_ids = engine.step_ids_for_phases(phases, include_confirm=False)
    report = engine.run_steps(step_ids, stop_on_fail=True)
    _write_json_report(getattr(args, "json", None), report)
    return 0 if report["ok"] else 1


def cmd_verify(args: argparse.Namespace) -> int:
    phases = ("P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10", "P11")
    return cmd_phases(args, phases)


def cmd_down(args: argparse.Namespace) -> int:
    _, _, _, engine = _build_runtime(args)
    steps = ["P12.1"]
    if args.volumes or args.wipe:
        steps.append("P12.2")
    if args.wipe:
        steps.append("P12.3")
    report = engine.run_steps(steps, stop_on_fail=True)
    return 0 if report["ok"] else 1


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        validate_bind_address(args.bind, args.i_know)
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    paths, runner, state, engine = _build_runtime(args)
    collector = TelemetryCollector(paths, runner, state)
    ctx = C2ServerContext(paths, engine, collector)
    engine._on_update = ctx.notify_step_update

    httpd = create_http_server(args.bind, args.port, ctx, i_know=args.i_know)
    ctx.start_background()
    print(f"Wallfacer C2 listening on http://{args.bind}:{args.port}/", flush=True)
    print(f"Auth token (printed once): {ctx.token}", flush=True)
    print(f"Open: http://{args.bind}:{args.port}/#token={ctx.token}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Wallfacer C2...", flush=True)
    finally:
        ctx.stop_background()
        httpd.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wf_c2.py",
        description="Wallfacer C2 single-glass console and headless verifier (stdlib only)",
    )
    parser.add_argument("--demo-dir", default=None, help="Override runtime-demo directory path")
    parser.add_argument("--cpu", action="store_true", help="Force CPU-only inference mode (WF_GPU_LAYERS=0)")
    parser.add_argument("--psk-settle", type=int, default=None, help=f"WF_PSK_SETTLE seconds (>= {MIN_PSK_SETTLE_S})")

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pre = sub.add_parser("preflight", help="Run P0 host preflight checks")
    p_pre.add_argument("--json", default=None, help="Write JSON report to path")
    p_pre.set_defaults(func=lambda a: cmd_phases(a, ("P0",)))

    p_setup = sub.add_parser("setup", help="Run P1..P6 setup and verification")
    p_setup.add_argument("--json", default=None, help="Write JSON report to path")
    p_setup.set_defaults(func=lambda a: cmd_phases(a, ("P1", "P2", "P3", "P4", "P5", "P6")))

    p_up = sub.add_parser("up", help="Run P7..P9 enclave start, dark scan, and tunnel settle")
    p_up.add_argument("--json", default=None, help="Write JSON report to path")
    p_up.set_defaults(func=lambda a: cmd_phases(a, ("P7", "P8", "P9")))

    p_probe = sub.add_parser("probe", help="Run P10 end-to-end operator connection test")
    p_probe.add_argument("--json", default=None, help="Write JSON report to path")
    p_probe.set_defaults(func=lambda a: cmd_phases(a, ("P10",)))

    p_ver = sub.add_parser("verify", help="Run P0..P11 headless verification")
    p_ver.add_argument("--all", action="store_true", help="Run all non-destructive phases P0..P11")
    p_ver.add_argument("--json", default=None, help="Write JSON report to path")
    p_ver.set_defaults(func=cmd_verify)

    p_down = sub.add_parser("down", help="Run P12 teardown")
    p_down.add_argument("--volumes", action="store_true", help="Also remove node state volumes (P12.2)")
    p_down.add_argument("--wipe", action="store_true", help="Remove volumes and wipe demo keys/bundles (P12.2..P12.3)")
    p_down.set_defaults(func=cmd_down)

    p_srv = sub.add_parser("serve", help="Start browser C2 console (loopback only by default)")
    p_srv.add_argument("--bind", default="127.0.0.1", help="Bind address (default 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8765, help="Bind port (default 8765)")
    p_srv.add_argument("--i-know", action="store_true", help="Allow binding non-loopback address")
    p_srv.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
