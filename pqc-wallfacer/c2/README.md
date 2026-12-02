# Wallfacer C2 Console

Single-glass Python command and control console that sets up, starts, monitors, and verifies the Wallfacer demo enclave on one Docker host. Uses Python 3.11+ standard library only on the host (nothing installed via pip).

## Quick start

```bash
# 1. Host preflight (P0)
python3 c2/wf_c2.py preflight

# 2. Build images, generate demo PKI/ceremony, node keys + paper-QR relay, bundles, model/policy, readability gate (P1..P6)
python3 c2/wf_c2.py setup

# 3. Start enclave, run dark perimeter scan, wait for tunnel & hold-down release (P7..P9)
python3 c2/wf_c2.py up

# 4. Run end-to-end operator connection test (P10)
python3 c2/wf_c2.py probe

# 5. Or run the full headless verification P0..P11 (excluding confirm-only destructive tests)
python3 c2/wf_c2.py verify --all --json report.json

# 6. Launch the single-glass browser console on 127.0.0.1:8765
python3 c2/wf_c2.py serve

# 7. Teardown (P12)
python3 c2/wf_c2.py down --wipe
```

For CPU-only hosts without `/dev/dri/renderD128` or a `render` group, pass `--cpu` to use `c2/compose.demo.cpu.yaml` (`WF_GPU_LAYERS=0`).

## CLI commands

| Command | Scope | Notes |
| --- | --- | --- |
| `python3 c2/wf_c2.py preflight` | P0 | Docker, Compose, WireGuard module, GPU/render, disk, port, subnet, Python |
| `python3 c2/wf_c2.py setup` | P1 to P6 | Idempotent: outputs that already verify are marked `pass (kept)` |
| `python3 c2/wf_c2.py up` | P7 to P9 | Refuses to start if image IDs drifted from `state.json` (P1.6) |
| `python3 c2/wf_c2.py probe` | P10 | Runs `wallfacer/c2-probe` inside `node-b` netns and correlates gatekeeper digest |
| `python3 c2/wf_c2.py verify --all --json report.json` | P0 to P11 | Exits 0 only if every non-confirm step passes (or warns where permitted) |
| `python3 c2/wf_c2.py serve [--bind 127.0.0.1] [--port 8765]` | UI | Non-loopback `--bind` is refused without `--i-know` |
| `python3 c2/wf_c2.py down [--volumes] [--wipe]` | P12 | `--wipe` removes `pki/`, `secret/`, `sign/`, `keyroll/` and keeps `c2/` logs |

## Console panels

| Panel | Content | Refresh |
| --- | --- | --- |
| Actions | Fixed allowlist of operations; destructive tests (`down`, `wipe`, `rollback-test`, `stale-test`) require two-step nonce confirmation | On click |
| Perimeter | Per-node status, restart count, bundle serial, peer count, key relay mode, pqsk verification, hold-down state and reason, 180 s settle countdown, P8 dark scan | 2 s |
| Tunnel | WireGuard latest handshake age, Rosenpass PSK presence, 16-hex SHA-256 PSK hash (hashed inside container), PSK age, rotation count | 2 s |
| Data IO | WireGuard rx/tx bytes and rates, 5-minute SVG sparkline, gatekeeper decisions by route/decision and deny reasons, last P10 probe timeline card | 2 s / on run |
| Provenance | Verified model name, verify time and policy, GGUF SHA3-256 prefix, 6 trust anchor fingerprints and ceremony decode match, gatekeeper Merlin status and tool count | 5 s |
| Setup | Ordered P0 to P12 step table with state (`pending`, `running`, `pass`, `pass (kept)`, `warn`, `fail`, `skipped`), duration, and evidence | On change |
| Event log | Merged, time-sorted service logs filterable by service and severity | 2 s |

## Step summary (P0 to P12)

| Phase | Name | Key verification |
| --- | --- | --- |
| P0 | Host preflight | Engine >= 26, Compose >= 2.24, `wireguard` module, GPU or CPU WARN, >= 20 GB disk, port 8765 free, no `172.31.77.0/24` overlap, Python >= 3.11 |
| P1 | Images | 7 core images + `wallfacer/c2-probe`, OpenSSL 3.5, pinned Rosenpass and llama-server, drift guard |
| P2 | Demo PKI & ceremony | SLH Cold Root A, ML-DSA Bridge Root B, TLS Int CA, 4 signing keys, 6 fingerprints, `wf-keyroll ceremony` PDF decode match |
| P3 | Node keys & paper QR | `rp genkey`/`pubkey` for `node-a` and `node-b`, `NODE_A_PQSK_SHA3` pin, sealed paper-QR encode/stash/verify/decode for `node-b`, wrong-passphrase refusal |
| P4 | Peer bundles | `SERIAL=1`, `peers.conf`, dual-family `wf-sign`, `wf-verify` (`dual-and` and `hash-only`), `own-bundles` chown 0:0 |
| P5 | Model & policy | Inbox GGUF SHA-256 match, stage `model.meta`, dual-sign model and `policy.json` |
| P6 | Readability gate | Service-user `test -r` checks for `node-a`, `node-b`, `inference`, `gatekeeper`, plus Compose JSON hardening assertions |
| P7 | Start enclave | Ordered bring-up of `inference`, `gatekeeper`, `node-a` + `door-a`, `node-b` + `probe-wan`; interface and nftables hold-down checks |
| P8 | Dark perimeter scan | WAN TCP probes to `172.31.77.10` and `172.31.77.20` must time out; pre-settle tunnel probe from `node-b` must fail |
| P9 | Tunnel & hold-down | WireGuard handshakes, Rosenpass PSKs on both nodes, 180 s settle countdown, `holddown OFF`, PSK rotation observed |
| P10 | Connection test | End-to-end TCP -> gatekeeper -> inference -> return over WireGuard, SHA-384 digest correlation, rx/tx byte delta check |
| P11 | Fail-closed tests | Firewall Base64 block (403), disallowed tool deny, consequential tool gate (when Merlin loaded), tampered model/policy/bundle refusal, optional rollback and stale-PSK tests |
| P12 | Teardown | Stop stack, optional volume removal and demo key wipe while preserving `runtime-demo/c2/audit.jsonl` and `state.json` |

## Security invariants

- Loopback-only bind (`127.0.0.1:8765`) unless `--i-know` is explicitly passed.
- 32-byte random Bearer token printed once at startup; required on `/api/*` and `/events`.
- Fixed action allowlist; no free-text shell execution, no `shell=True`, no `os.system`, no `os.popen`.
- Strict `Content-Security-Policy: default-src 'self'` with zero external requests.
- Private keys and WireGuard PSKs are never read on the host; PSKs and peer keys are hashed before crossing container boundaries, and `audit.jsonl` / `state.json` / SSE snapshots are scrubbed.
- `WF_PSK_SETTLE` is enforced to be at least 180 seconds.

## Troubleshooting

- **P0.3 fails (`wireguard` module missing)**: Load it on the host with `sudo modprobe wireguard`.
- **P0.4 shows WARN**: No `/dev/dri/renderD128` or `render` group detected. C2 automatically switches to CPU mode (`WF_GPU_LAYERS=0`).
- **P5.1 fails**: Place one small instruct `.gguf` model and its `.sha256` checksum file in `infrastructure/runtime-demo/inbox/`.
- **P7.2 shows WARN (503)**: Merlin model weights are not loaded in the gatekeeper image. Chat inference and firewall tests still run; P11.3 (`delete_file` consequential tool test) is skipped.
- **P1.6 image drift**: An image was rebuilt outside C2. Re-run `python3 c2/wf_c2.py setup` to refresh `state.json`.
- **Running unit tests**:
  ```bash
  python3 -m unittest discover -s pqc-wallfacer/c2/tests -v
  ```
