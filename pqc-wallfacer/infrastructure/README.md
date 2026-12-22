# Wallfacer enclave containers — first slice

Container images for the first build phases of the Wallfacer requirements (roots of trust, dark perimeter, provenance guard, gatekeeper, local inference). Requirement IDs refer to *Wallfacer Architecture — Infrastructure Requirements*.

## Images

| Image | Role | Base | Network | Requirements |
| --- | --- | --- | --- | --- |
| `wallfacer/base` | OpenSSL 3.5 policy (`SecP384r1MLKEM1024` default, optional `FrodoKEM-1344` via `oqs-provider`), `wf-verify` v2, `wf-tls-policy`, uid 10001 `wf` | debian:trixie-slim | — | PKI-01, PKI-05, PRV-05, Rev 2 |
| `wallfacer/pki` | Offline CA (`wf-ca`, `SLH-DSA-SHA2-256s` sole enclave cold root, `ML-KEM-1024`) and dual-family signer (`wf-sign` v2: `SLH-DSA-SHA2-256s` + `ML-DSA-87`) | base | none | PKI-02..09, PRV-01..04, MSH-05, Rev 2 |
| `wallfacer/keyroll` | Offline paper QR key-roll & dual-family ceremony (`wf-keyroll`) — radio/IP alternative for PQC private & public keys and cold root fingerprints | base + Python 3 venv (`segno`, `reportlab`, `zxing-cpp`, `cryptography`) | none | MSH-04, OOB key relay, Rev 2 |
| `wallfacer/gateway` | WireGuard + Rosenpass (default) or optional OpenVPN 2.6 (`WF_VPN_BACKEND=openvpn`), nftables default drop, PSK hold-down, dual-family bundle verify (`--role bundle`), paper-QR key verify | base + Rosenpass built from tag + OpenVPN 2.6 | host | NET-01..09, MSH-01..06, MSH-12, Rev 2 |
| `wallfacer/gatekeeper` | Allow-list, LLM firewall, Merlin on CPU, chat proxy, mandatory dual-family `policy.json` check (`--role config`) | base + Python 3.13 venv | `agent_net`, `model_net` | GATE-01..08, FW-01..04, FW-08, Rev 2 |
| `wallfacer/inference` | llama.cpp server on Vulkan, fail-closed dual-family GGUF loader (`wf-verify --role gguf`) | base + llama.cpp built from tag | `model_net` | CMP-01, CMP-02, CMP-09, PRV-05, WF-02, Rev 2 |
| `wallfacer/ui` | ThereminQ Jupyter desktop: noVNC, Jupyter, VS Code, PyQrack | `twobombs/thereminq-tensors:jupyter` by digest | `ui_int` | CMP-01, CMP-03, CMP-07 |
| `wallfacer/ui-door` | socat relay publishing UI ports on the WireGuard address only | base + socat | `ui_pub`, `ui_int` | NET-01, NET-02 |

## Build inputs (`.env`)

| Variable | Used by | Default | Note |
| --- | --- | --- | --- |
| `DEBIAN_IMAGE` | base, inference build | `debian:trixie-slim` | Pin by `@sha256:` digest |
| `ENABLE_OQS_PROVIDER` | base build | `0` | Set `1` to build `liboqs` + `oqsprovider.so` for enclave-internal `FrodoKEM-1344` / `HQC` TLS |
| `RUST_IMAGE` | gateway build | `rust:slim-trixie` | |
| `ROSENPASS_VERSION` | gateway | `v0.2.2` | Git tag |
| `MERLIN_REF` | gatekeeper | none (required) | kontext-security/merlin commit |
| `LLAMA_CPP_REF` | inference | none (required) | llama.cpp release tag |
| `TORCH_VERSION` | gatekeeper | `2.9.0` | CPU wheel index only |
| `MERLIN_HF_REVISION` | gatekeeper | `21b6f2cc…eea5` | Build arg; checkpoint SHA-256 `075d68f8…4c86` checked at build and every start |
| `THEREMINQ_JUPYTER_IMAGE` | ui | none (required) | `twobombs/thereminq-tensors:jupyter@sha256:…`; `build.sh` refuses a tag without digest |
| `WF_VERIFY_POLICY` | gateway, inference, gatekeeper | `dual-and` | `dual-and` (steady-state `SLH-DSA-SHA2-256s` + `ML-DSA-87` AND-combiner) or `hash-only` (zero-resign emergency `SLH-DSA-SHA2-256s` fallback) |
| `WF_TLS_KEX_PROFILE` | enclave internal TLS | `mlkem1024` | `mlkem1024` (`SecP384r1MLKEM1024`, $k=4$) or `frodokem1344` (requires `ENABLE_OQS_PROVIDER=1` + `WF_ENABLE_OQS_PROVIDER=1`) |
| `WF_VPN_BACKEND` | gateway runtime | `rosenpass` | `rosenpass` (default WireGuard + Rosenpass) or `openvpn` (legacy option via `compose.openvpn.yaml`) |
| `WF_OVPN_PROFILE` | gateway (OpenVPN) | `pqc` | `pqc` (TLS 1.3 + `SecP384r1MLKEM1024` + `ML-DSA-87`/`SLH-DSA`) or `legacy-compat` (requires `WF_ALLOW_LEGACY_CRYPTO=1`) |
| `WF_OVPN_ROLE` | gateway (OpenVPN) | `server` | `server` (enclave gateway) or `client` (site-to-site / peer gateway) |
| `WF_KEY_RELAY` | gateway runtime | `radio` | `radio` (default) or `paper-qr` (enforces `0600`/`0400` mode and SHA3-256 verification on `/secret/pqsk`) |
| `WF_PQSK_SHA3_256` | gateway runtime | empty | Optional SHA3-256 hex pin for `/secret/pqsk` (falls back to `/secret/pqsk.sha3_256` from `wf-keyroll decode --write-checksum`) |

`./build.sh` builds in dependency order, pushes nothing, and prints the image IDs to sign.

## Runtime layout (`./runtime`)

| Path | Contents | Mounted into |
| --- | --- | --- |
| `pki/` | `root/` (`SLH-DSA-SHA2-256s` Cold Root A), `root-mldsa/` (`ML-DSA-87` Bridge Root B), `tls/` (pure `SLH-DSA-SHA2-256s` Enclave Int CA), `web/`, `keys/` | pki, keyroll (offline host only) |
| `keyroll/` | Printable A4 QR PDFs, ceremony sheets, scanned PNGs, or frame dumps (`WFK1`) | keyroll (offline host only) |
| `trust/overlay-slh.pub.pem`, `trust/overlay-mldsa.pub.pem` | Dual-family (`SLH-DSA-SHA2-256s` + `ML-DSA-87`) public keys verifying peer bundles | gateway (`:ro`) |
| `trust/artifact-slh.pub.pem`, `trust/artifact-mldsa.pub.pem` | Dual-family (`SLH-DSA-SHA2-256s` + `ML-DSA-87`) public keys verifying GGUF models, containers & gatekeeper `policy.json` | inference (`:ro`), gatekeeper (`:ro`) |
| `bundle/` | `SERIAL`, `peers.conf`, `peers/<name>/`, `MANIFEST.wfsig2` | gateway (`:ro`) |
| `secret/rosenpass/` | This node's `rp genkey` output, or paper-QR decoded `pqsk` (+ optional `pqsk.sha3_256`) | gateway (`:ro`), keyroll (offline) |
| `models/current/` | One `.gguf`, `model.meta`, optional `chat_template.jinja`, `MANIFEST.wfsig2` | inference (`:ro`) |
| `policy.json`, `policy.json.wfsig2` | Gatekeeper allow-list (`gatekeeper/policy.example.json` as template), mandatory `wf-sign --role config` signature | gatekeeper (`:ro`) |
| `secret/jupyter_token` | ≥ 32 characters, e.g. `openssl rand -hex 32` | ui (compose secret) |
| `secret/vnc_password` | ≥ 8 characters, not `00000000` | ui (compose secret) |
| `ui/work/` | Notebooks and results that survive restarts | ui at `/notebooks/work` |

`peers.conf` format, one peer per line: `<name> <endpoint|-> <allowed-ips>`; `-` means the peer dials in.

## First run

| Step | Where | Command |
| --- | --- | --- |
| 1 | Offline host | `docker compose --profile offline run --rm pki wf-ca init-root "Wallfacer SLH Cold Root A"` (`SLH-DSA-SHA2-256s`, 10y) |
| 2 | Offline host | `… pki wf-ca init-bridge-root "Wallfacer ML-DSA Bridge Root B"` (`ML-DSA-87`, 10y, optional Chromium 156 bridge) |
| 3 | Offline host | `… pki wf-ca init-tls "Wallfacer Enclave Int CA 2026"` (pure `SLH-DSA-SHA2-256s`, 3y), then move cold root `.key` files to air-gapped storage |
| 4 | Offline host | `… pki wf-ca signing-key artifact` and `… signing-key overlay` (creates `<name>-slh.{key,pub.pem}` + `<name>-mldsa.{key,pub.pem}`); optionally `… kem-key enclave` (`ML-KEM-1024`) |
| 5 | Offline host | Record both cold root `SHA3-256` fingerprints and provision dual artifact public keys onto numbered A4 QR ceremony sheets: `docker compose --profile offline run --rm keyroll wf-keyroll ceremony --slh-root /pki/root/root.crt --mldsa-root /pki/root-mldsa/root.crt --slh-pub /pki/keys/artifact-slh.pub.pem --mldsa-pub /pki/keys/artifact-mldsa.pub.pem -o /keyroll/ceremony.pdf --log /keyroll/ceremony.json` |
| 6 | Each node | `rp genkey runtime/secret/rosenpass` and `rp pubkey runtime/secret/rosenpass pub` *(or use the Paper QR Relay alternative below to move a PQC private key off-radio)* |
| 7 | Offline host | Collect `pub/` dirs into `bundle/peers/<name>/`, write `peers.conf` and `SERIAL`, then `… pki wf-sign --role bundle /sign/bundle /pki/keys/overlay-slh.key /pki/keys/overlay-mldsa.key` |
| 8 | Quarantine host | Put GGUF + `model.meta` (name, quant, source URL, licence, upstream hash) in a dir, then `wf-sign --role gguf <dir> /pki/keys/artifact-slh.key /pki/keys/artifact-mldsa.key` (streams in 4 MiB chunks into `SHA3-256` + `SHA-512` -> `MANIFEST.wfsig2`) |
| 9 | Quarantine host | `docker pull twobombs/thereminq-tensors:jupyter`, record the digest, import the image into the enclave host, set `THEREMINQ_JUPYTER_IMAGE` |
| 10 | Enclave host | Decode/copy `artifact-{slh,mldsa}.pub.pem` and `overlay-{slh,mldsa}.pub.pem` to `runtime/trust/`, bundle and model into `runtime/`, write the two UI secrets, then `docker compose up -d` |

## Alternative to radio network: out-of-band paper QR relay for PQC private keys

When the LoRa / Reticulum radio network is unavailable, denied, or disallowed for private key material, use the air-gapped `wallfacer/keyroll` container (`network_mode: none`) to relay a PQC private key (Rosenpass Classic McEliece `pqsk` or OpenSSL 3.5 ML-DSA-87 / ML-KEM-1024 / SLH-DSA-SHA2-256s `.key`) physically on **2 A4 sheets**, passphrase-sealed with `scrypt` + `AES-256-GCM`:

| Step | Where | Command |
| --- | --- | --- |
| A | Provisioning / offline host | `docker compose --profile offline run --rm keyroll wf-keyroll encode /secret/rosenpass/pqsk -o /keyroll/node01-pqsk.pdf --node wf-node-01 --allow-secret --seal` |
| B | Out-of-band | Print `runtime/keyroll/node01-pqsk.pdf` (2 A4 sheets). Deliver the printed sheets physically, and read the **Key SHA3-256** and seal passphrase over a separate channel. |
| C | Receiving enclave host (offline) | Scan the sheets into `runtime/keyroll/scans/` and verify before writing: `docker compose --profile offline run --rm keyroll wf-keyroll verify /keyroll/scans/*.png --expect <KEY-SHA3-256>` |
| D | Receiving enclave host (offline) | Reassemble the private key atomically (mode `600`) and emit its gateway checksum: `docker compose --profile offline run --rm keyroll wf-keyroll decode /keyroll/scans/*.png -o /secret/rosenpass/pqsk --expect <KEY-SHA3-256> --write-checksum` |
| E | Receiving enclave host | Set `WF_KEY_RELAY=paper-qr` (and optionally `WF_PQSK_SHA3_256=<KEY-SHA3-256>`) in `.env`, shred the printed sheets, and start the enclave with `docker compose up -d`. |

On startup, `gateway-entrypoint.sh` refuses to start Rosenpass if `WF_KEY_RELAY=paper-qr` and `/secret/pqsk` is missing, has permissions wider than `600`/`400`, or fails the SHA3-256 check against `WF_PQSK_SHA3_256` / `/secret/pqsk.sha3_256`. The same `wf-keyroll` workflow also handles PKI private keys under `/pki/keys/`, dual-family ceremony sheets (`wf-keyroll ceremony`), and static public keys (`/sign/bundle/peers/<name>/pqpk`). See [`../README-paper-keyroll.md`](../README-paper-keyroll.md) for sheet counts and scanning guidance.

## Legacy VPN option: OpenVPN (`WF_VPN_BACKEND=openvpn`)

WireGuard + Rosenpass remains the default Layer 1 perimeter. When legacy compliance, TCP/443 firewall traversal, or a host lacking the `wireguard` kernel module requires OpenVPN, switch `wallfacer/gateway` via `compose.openvpn.yaml` (`/dev/net/tun` required instead of the `wireguard` module):

| Profile (`WF_OVPN_PROFILE`) | Use case | TLS & KEX | Certificates | Control-channel PSK | Data cipher & revocation |
| --- | --- | --- | --- | --- | --- |
| `pqc` *(default)* | Protocol/transport/kernel legacy requirement; endpoints run OpenVPN 2.6 + OpenSSL 3.5 | TLS 1.3 only, `SecP384r1MLKEM1024` (or `FrodoKEM-1344` via `wf-tls-policy`) | `ML-DSA-87` or `SLH-DSA-SHA2-256s` from `wf-ca sign-vpn-csr` (all CA chain certs must be PQC) | Mandatory 256-bit `tls-crypt-v2` (or `v1`) | `AES-256-GCM:CHACHA20-POLY1305`, `dh none`, `crl-verify`, `ccd-exclusive` |
| `legacy-compat` *(requires `WF_ALLOW_LEGACY_CRYPTO=1`)* | Legacy OpenVPN 2.5/2.6 clients without OpenSSL 3.5 / PQC support | TLS 1.2/1.3 via isolated `/etc/wallfacer/openssl-legacy-vpn.cnf`, hybrid-preferred PQC-to-ECDHE fallback | ECDSA (`P-256`/`P-384`/`P-521`), Ed25519/Ed448, or RSA ≥ 3072 from an isolated legacy CA (never Cold Root A) | Mandatory 256-bit `tls-crypt-v2` (or `v1`) | `AES-256-GCM:CHACHA20-POLY1305`, `dh none`, `crl-verify`, `ccd-exclusive` |

Both profiles keep the dual-family PQC bundle check (`wf-verify --role bundle`), monotonic `SERIAL` rollback guard, default-drop `nftables` ruleset (opening only the configured UDP/TCP OpenVPN port in `server` role, and none on `client` role), mode `0600`/`0400` + optional SHA3-256 key verification, and tunnel hold-down until `wfovpn0` has an active IPv4 tunnel address.

### Provisioning & running (`pqc` profile)

1. Generate single-purpose VPN CSRs (`ML-DSA-87`) and sign on the offline CA host:
   - `wf-ca sign-vpn-csr server server.csr server.crt 14` (`serverAuth` EKU only)
   - `wf-ca sign-vpn-csr client client.csr client.crt 14` (`clientAuth` EKU only)
   - `wf-ca crl` (creates `/pki/tls/crl.pem`)
2. Generate `tls-crypt-v2` keys (can also be relayed off-radio with `wf-keyroll encode --allow-secret --seal`):
   - `openvpn --genkey tls-crypt-v2-server runtime/secret/openvpn/tls-crypt-v2.key`
   - `openvpn --tls-crypt-v2 runtime/secret/openvpn/tls-crypt-v2.key --genkey tls-crypt-v2-client client-tc.key`
3. Build the dual-signed peer bundle under `runtime/bundle/` containing `SERIAL`, `ca-chain.pem`, `crl.pem`, and `peers.conf` (`<client-cn> <static-ip>` for `server` role, or `<server-cn> <host:port>` for `client` role), then run `wf-sign --role bundle /sign/bundle /pki/keys/overlay-slh.key /pki/keys/overlay-mldsa.key`.
4. Place `server.crt`, `server.key` (mode `0600`), and `tls-crypt-v2.key` (mode `0600`) in `runtime/secret/openvpn/` and launch:
   ```sh
   WF_SECRET_DIR=./runtime/secret/openvpn docker compose -f compose.yaml -f compose.openvpn.yaml up -d
   ```
   See [`gateway/openvpn-client.ovpn.example`](gateway/openvpn-client.ovpn.example) for an external client template.

## UI (ThereminQ Jupyter desktop)

| Endpoint (over WireGuard) | Service | Auth |
| --- | --- | --- |
| `http://<WF_UI_BIND>:6080` | noVNC desktop: XFCE, Chrome on local Jupyter, VS Code, terminal | VNC password |
| `http://<WF_UI_BIND>:8888` | Jupyter notebook server, `/notebooks` | Jupyter token |
| inside the UI: `OPENAI_BASE_URL` | Gatekeeper `/v1` → signed model in `inference` | firewall + sanitizer |

Traffic path: WireGuard peer → `rosenpass0` → gateway forward rule to bridge `wf-ui` (`WF_FORWARD_IF=wf-ui`) → `ui-door` → `ui_int` → `ui`. The UI container has no route out; `ui-door` can reach the tunnel and the UI only, because the gateway forward policy drops everything else leaving `wf-ui`.

| Upstream `run-boards` behaviour | In `wallfacer/ui` |
| --- | --- |
| Jupyter `token=''`, `password=''` on 0.0.0.0 | Token from secret via `JUPYTER_TOKEN`, ≥ 32 chars |
| VNC password file `00000000` baked in | Removed at build; written from secret at start |
| xrdp on 3389, PulseAudio system daemon | Not started |
| `GITS-SAC.sh`: downloads Qwen GGUF shards from Hugging Face, serves them unsigned on 9931 | Not started; Ai goes to the signed model via the gatekeeper |
| TensorBoard on 127.0.0.1 | Not started (start it from a notebook when needed) |
| VS Code defaults | Telemetry, updates and extension auto-update off |
| `QRACK_LIB_PATH` | Set to `/usr/local/lib/qrack/libqrack_pinvoke.so` |
| GPU | `/dev/dri` + `/dev/kfd` passed for PyQrack OpenCL / Vulkan |

## Gatekeeper API

| Route | Body | Result |
| --- | --- | --- |
| `POST /v1/tool-call` | `user_request`, `history`, `current_action{name, arguments}`, `tool_descriptions` | `allow` · `deny` · `approval_required` |
| `POST /v1/tool-output` | `output` | `allow` with sanitized text · `deny` (`WF_OUTPUT_MODE=block`) · `flag` |
| `POST /v1/chat/completions` | OpenAI-style `messages` | Firewall + sanitize, forwarded to inference with `stream=false`; 403 on firewall hit |
| `GET /healthz` | — | 200 when Merlin is loaded, else 503 |

Decision order for tool calls: shape check → allow-list (tool, every argument by full-match regex) → syntax + entropy on `user_request` and `scan_args` → sanitize → Merlin with timeout → threshold → consequential rule.

| Deny reason | Meaning |
| --- | --- |
| `tool_not_allowed`, `argument_not_allowed:*`, `argument_pattern:*` | Outside the allow-list |
| `firewall` | Syntax or entropy layer hit; `findings` lists rule and span |
| `merlin_unsafe` | Calibrated score at or above `threshold` |
| `merlin_unavailable`, `merlin_error`, `merlin_timeout` | Fail closed |

| Firewall setting | Default | Effect |
| --- | --- | --- |
| `WF_FW_WINDOW` | 128 chars | Entropy window; shorter text is left to the syntax layer |
| `WF_FW_STEP` | 16 chars | Window stride |
| `WF_FW_ENTROPY` | 5.0 bits/char | Above this a window is a hit |

## Gateway hold-down

| Condition | nftables state |
| --- | --- |
| Startup, or any peer without a Rosenpass PSK | All traffic on `rosenpass0` dropped |
| All peers have a PSK for ≥ `WF_PSK_SETTLE` (180 s) | Released; no session derived before the first PSK can survive WireGuard's 180 s reject limit |
| Any peer PSK unchanged for > `WF_PSK_STALE` (300 s) | Re-engaged |
| `rp` exits | Container exits; restart comes back held down |

Public interface accepts only UDP to the Rosenpass port and port + 1 (WireGuard); everything else is dropped without reply.

## Test status

| Item | Status |
| --- | --- |
| Firewall layers and gatekeeper decisions | 29 unit tests pass (`python3 -m unittest test_gatekeeper`), Merlin stubbed |
| Paper QR private-key relay, sealing, PDF/QR round-trip, `wf-ca fingerprint`, gateway `verify_pqsk` | 15 tests pass (`python3 -m unittest ../test_paper_keyroll.py`) |
| Dual-family PQC hardening (`wf-sign` / `wf-verify` v2 `dual-and` & `hash-only` zero-resign fallback, 4 MiB streaming `SHA3-256` + `SHA-512`, SPKI key binding, context-string isolation, downgrade/tamper rejection, `inference-entrypoint.sh` gate, `wf-ca` `SLH-DSA-SHA2-256s` Cold Root A + `ML-KEM-1024` + cross-signing, `wf-keyroll ceremony` 300-dpi PDF round-trip, `SecP384r1MLKEM1024` + `wf-tls-policy` `FrodoKEM-1344` gate) | Verified end-to-end on Debian 13 (`trixie`) / OpenSSL 3.5.9 containers (`python3 -m unittest ../test_dual_family_hardening.py`) |
| Shell syntax | All POSIX `sh` and `bash` scripts pass `sh -n` / `bash -n` |
| UI secret guards (short token, missing secret, default VNC password) | Refuse to start, as intended |
| Rosenpass `rp` multi-host tunnel, Vulkan GPU device access, UI desktop start | Needs multi-node WireGuard / GPU host |

Measured entropy in tests: English ≈ 4.2 bits/char, random Base64 > 5.0 at 128-char windows, hex ≤ 4.0 (caught by `hex_run` instead).

## Not in this slice

| Requirement | Gap |
| --- | --- |
| MSH-03, MSH-04 | Overlay controller and TPM-sealed enrollment; bundles are assembled and signed by hand (step 6) |
| MSH-07..MSH-10 | Constant-rate padding daemon |
| QKD-01..QKD-11 | ETSI GS QKD 014 client and hybrid key mix |
| PRV-02, PRV-06 | OCI referrer signatures and internal registry; `build.sh` prints image IDs for manual signing |
| GATE-06 | Injection classifier on tool outputs; only the firewall layers run today |
| FW-05, WF-03, WF-04 | Paraphrase step, statistical weight audit, canary probing |
| HW-* | Host-level: measured boot, disk encryption, BMC isolation |
| NVIDIA on Vulkan | Container needs the host's NVIDIA Vulkan ICD JSON and driver libraries mounted; only Mesa RADV ships in the image |
| UI hardening | Runs as root with no capabilities (upstream layout assumes `/root`); Chrome runs `--no-sandbox` as upstream; classic VNC auth uses only 8 password characters, so the tunnel is the real boundary |
| UI packages | No egress, so `pip install` inside notebooks fails; new packages come in through a rebuilt, re-signed image |
| Gateway host | The gateway's forward policy drops all routed Docker traffic on the host; run no other container stacks there |
