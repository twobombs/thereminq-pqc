<img width="1016" height="443" alt="Screenshot from 2026-01-01 15-36-30" src="https://github.com/user-attachments/assets/b5c8d613-5dac-484a-baef-0032dfd8e484" />

# ThereminQ-PQC

Post-Quantum Cryptography (PQC) infrastructure, enclave blueprints, emergency web TLS migration tooling, and legacy PQC/cryptanalysis containers. Built around an **OpenSSL 3.5 / Debian 13 (`trixie`)** baseline with NIST-standardized post-quantum primitives (**ML-DSA**, **ML-KEM**, **SLH-DSA**) and **Classic McEliece** via Rosenpass.

## Repository Overview

| Directory / File | Description | Documentation |
| --- | --- | --- |
| [`pqc-wallfacer/`](pqc-wallfacer/) | Zero-trust post-quantum enclave for safeguarded LLM inference, autonomous agent workspaces, air-gapped key transport, and PQC web ingress | [Overview](pqc-wallfacer/README.md) |
| [`pqc-wallfacer/documentation/`](pqc-wallfacer/documentation/) | Wallfacer doctrine, enclave blueprint, architecture flow, four-layer security model, and arXiv references | [Documentation](pqc-wallfacer/documentation/README.md) |
| [`pqc-wallfacer/infrastructure/`](pqc-wallfacer/infrastructure/) | Hardened Docker enclave stack (8 images), `compose.yaml`, offline PKI, WireGuard + Rosenpass gateway, semantic LLM gatekeeper, Vulkan inference, and ThereminQ UI | [Infrastructure Guide](pqc-wallfacer/infrastructure/README.md) |
| [`pqc-wallfacer/wallfacer_paper_keyroll.py`](pqc-wallfacer/wallfacer_paper_keyroll.py) | Out-of-band A4 paper QR key-roll (`wf-keyroll`) for relaying PQC private keys, static keys, and PSKs without radio or IP | [Paper Key-Roll Guide](pqc-wallfacer/README-paper-keyroll.md) |
| [`pqc-wallfacer/web-ingress/`](pqc-wallfacer/web-ingress/) | Emergency dual-stack PQC certificate migration kit (classical + ML-DSA) for nginx, Apache httpd, edge containers, and Kubernetes ingress | [Web Ingress Guide](pqc-wallfacer/web-ingress/README.md) |
| [`pqc-legacy-apps/`](pqc-legacy-apps/) | Legacy experimental PQC & cryptanalysis containers (`dockerfiles/`, `miscfiles/`, `runfiles/`) | See [Legacy Apps](#legacy-containerized-apps-pqc-legacy-apps) |

---

## Wallfacer PQC Enclave (`pqc-wallfacer/`)

### 1. Architecture & Doctrine (`pqc-wallfacer/documentation/`)

Defines the four-layer zero-trust architecture detailed in [`The_Wallfacer_Doctrine.pdf`](pqc-wallfacer/documentation/The_Wallfacer_Doctrine.pdf), [`Wallfacer_Enclave_Blueprint.pdf`](pqc-wallfacer/documentation/Wallfacer_Enclave_Blueprint.pdf), [`wallfacer-architecture-flow.jpeg`](pqc-wallfacer/documentation/wallfacer-architecture-flow.jpeg), and hardened in [`Wallfacer Dual-Family PQC Hardening Recommendation (Rev 2).pdf`](pqc-wallfacer/Wallfacer%20Dual-Family%20PQC%20Hardening%20Recommendation%20%28Rev%202%29.pdf):

1. **Layer 1 — Dark Perimeter (WireGuard & Rosenpass, or optional OpenVPN)**: Hybrid post-quantum VPN tunnel (Classic McEliece 460896 / Kyber-ML-KEM / 256-bit PSK / X25519) with nftables default-drop enforcement, PSK hold-down, and out-of-band key establishment (LoRa / Reticulum radio or paper QR relay). Also supports an optional **OpenVPN 2.6** legacy gateway backend (`WF_VPN_BACKEND=openvpn`, `compose.openvpn.yaml`) offering `pqc` (TLS 1.3 + `SecP384r1MLKEM1024` + `ML-DSA-87`/`SLH-DSA-SHA2-256s` + `tls-crypt-v2`) and explicit opt-in `legacy-compat` (`WF_ALLOW_LEGACY_CRYPTO=1`) profiles.
2. **Layer 2 — Dual-Root Private PQC PKI**: Offline OpenSSL 3.5 Certificate Authority enforcing `SLH-DSA-SHA2-256s` (FIPS 205, stateless hash-based) as the sole air-gapped enclave cold root (`10y`), pure `SLH-DSA-SHA2-256s` Enclave Intermediate CA (`3y`), and `ML-KEM-1024` ($k=4$) internal key encapsulation (with staged provider-gated `FrodoKEM-1344` / `HQC` for enclave-internal TLS).
3. **Layer 3 — Dual-Family Artifact Provenance Guard (`wf-dual-sig-v2`)**: Fail-closed `SLH-DSA-SHA2-256s` + `ML-DSA-87` AND-combiner (`wf-sign` / `wf-verify` v2) streaming multi-gigabyte GGUF weights, peer bundles, and container archives in 4 MiB chunks (`SHA3-256` + `SHA-512`) with embedded SPKI DER `SHA3-256` key binding, FIPS 204/205 context-string domain isolation, and zero-resign emergency `WF_VERIFY_POLICY=hash-only` fallback.
4. **Layer 4 — Semantic API Gatekeeper & Cross-Certified Web Ingress**: Allow-list policy, syntax/entropy firewall, and CPU-hosted Merlin semantic classifier inside the enclave, paired with cross-certified dual-root web ingress (`pqc-ca` / `pqc-eval`) at the edge.

### 2. Enclave Container Infrastructure (`pqc-wallfacer/infrastructure/`)

Hardened container stack built on `debian:trixie-slim` (OpenSSL 3.5) with [`build.sh`](pqc-wallfacer/infrastructure/build.sh) and [`compose.yaml`](pqc-wallfacer/infrastructure/compose.yaml):

| Image | Role |
| --- | --- |
| `wallfacer/base` | OpenSSL 3.5 policy (`SecP384r1MLKEM1024` default, staged `FrodoKEM-1344` via `wf-tls-policy`), `wf-verify` v2, unprivileged `wf` user |
| `wallfacer/pki` | Offline CA (`wf-ca`: `SLH-DSA-SHA2-256s` cold root, `ML-KEM-1024`, web cross-signer) and dual-family signer (`wf-sign` v2), no network |
| `wallfacer/keyroll` | Air-gapped paper QR encoder/decoder/verifier & dual-family ceremony tool (`wf-keyroll`), no network |
| `wallfacer/gateway` | WireGuard + Rosenpass tunnel, nftables default-drop, PSK settle/stale hold-down, dual-family bundle verify, paper-QR key verification |
| `wallfacer/gatekeeper` | Tool-call allow-list, syntax/entropy LLM firewall, Merlin CPU classifier, OpenAI-compatible `/v1` proxy |
| `wallfacer/inference` | `llama.cpp` Vulkan server gated on fail-closed dual-family `wf-verify --role gguf` (`artifact-slh.pub.pem` + `artifact-mldsa.pub.pem`) |
| `wallfacer/ui` | Hardened ThereminQ Jupyter desktop (noVNC, Jupyter, VS Code, PyQrack) with zero egress |
| `wallfacer/ui-door` | `socat` relay exposing UI ports exclusively on the WireGuard interface |

See [`pqc-wallfacer/infrastructure/README.md`](pqc-wallfacer/infrastructure/README.md) for `.env` build pins, runtime layout, and first-run steps.

### 3. Out-of-Band Paper QR Key-Roll (`pqc-wallfacer/wallfacer_paper_keyroll.py`)

An air-gapped physical alternative to the LoRa / Reticulum radio network (`WF_KEY_RELAY=paper-qr`) for moving post-quantum keys and ceremony records on numbered A4 QR sheets using `WFK1` Base45 frames with per-frame CRC32 and SHA3-256 manifest verification:

- **Supported key material**: Classic McEliece 460896/348864 static public keys (`pqpk`) and secret keys (`pqsk`), ML-DSA-65/87, ML-KEM-768/1024, SLH-DSA-SHA2-256s, OpenSSL PKCS#8 PEM private keys, X.509 roots, and 256-bit PSKs.
- **Dual-family offline ceremony (`wf-keyroll ceremony`)**: Records `SHA3-256` fingerprints for both 10-year cold roots (`SLH-DSA-SHA2-256s` Cold Root A + `ML-DSA-87` Bridge Root B) and embeds scannable `WFK1` QR frames for both artifact-signing public keys on numbered A4 sheets.
- **Secret-key safeguards**: Raw and PEM PQC private keys are refused by default unless `--allow-secret` is explicitly passed; optional `--seal` wraps keys in a `WFSEAL1` (`scrypt` + `AES-256-GCM`) passphrase envelope (fitting `pqsk` onto 2 A4 sheets).
- **Fail-closed gateway handoff**: Supports dry-run `verify`, `--kid` selection, atomic mode `0600` writes, `--write-checksum`, and startup SHA3-256 + permission checks in `gateway-entrypoint.sh` (`WF_KEY_RELAY=paper-qr`, `WF_PQSK_SHA3_256`), plus `wf-ca fingerprint` for PKI keys.
- **Containerized workflow**: Available offline via `docker compose --profile offline run --rm keyroll wf-keyroll ...`.

See [`pqc-wallfacer/README-paper-keyroll.md`](pqc-wallfacer/README-paper-keyroll.md) for sheet counts, scanning guidance, and CLI examples.

### 4. Dual-Stack PQC Web Ingress Migration Kit (`pqc-wallfacer/web-ingress/`)

Emergency migration kit for existing websites under the assumption that RSA and ECC certificate authorities are no longer trustworthy. Adds a cross-certified **high-rank `ML-DSA-87`** certificate chain alongside the existing classical chain on **nginx**, **Apache httpd**, hardened **edge containers**, and **Kubernetes ingress** without breaking existing clients:

- **CLI tooling**:
  - [`pqc-eval`](pqc-wallfacer/web-ingress/bin/pqc-eval) — Live endpoint readiness, family-diversity, and rank grader (`L0 NO-PQC` -> `L1 PQC-KEX` -> `L2 DUAL` -> `L3 [LATTICE-ONLY]` / `L3 [MULTI-FAMILY]`, plus `[LOW-RANK-WARN]` on `ML-KEM-512` / `ML-DSA-44`).
  - [`pqc-ca`](pqc-wallfacer/web-ingress/bin/pqc-ca) — Offline cross-certified dual-root PQC web PKI (`SLH-DSA-SHA2-256s` Cold Root A + `ML-DSA-87` Bridge Root B, critical `nameConstraints` intermediate `web-mldsa-int-by-{slh,mldsa}.crt.pem`, `14–30d` `ML-DSA-87` leaf signing with `ML-DSA-44` prohibited, independent dual-root `x509_strict` verification, and dual `SHA3-256` fingerprints for `wf-keyroll`).
  - [`pqc-webconf`](pqc-wallfacer/web-ingress/bin/pqc-webconf) — In-place nginx and Apache config inventory, CSR emission, dry-run diff, atomic migration across three profiles (`compat`, `pqc-first`, `pqc-only`), automatic restore on config-test failure, removal, and byte-exact rollback.
  - [`pqc-k8s`](pqc-wallfacer/web-ingress/bin/pqc-k8s) & [`k8s/`](pqc-wallfacer/web-ingress/k8s/base/kustomization.yaml) — Kubernetes Ingress inventory, site planning, Secret generation, and Kustomize manifests (dual-stack `LoadBalancer`, PDB, NetworkPolicy) for placing a PQC edge in front of any ingress controller or Gateway.
- **Edge & toolbox images**: `pqc-web/edge-nginx`, `pqc-web/edge-apache` (read-only rootfs, uid 33, zero capabilities, live certificate reload without restart), and `pqc-web/tools` (OpenSSL 3.5 toolbox for hosts on older OpenSSL).
- **Client & browser validation**: Includes strict OpenSSL 3.5 client profile ([`client-pqc-strict.cnf`](pqc-wallfacer/web-ingress/profiles/client-pqc-strict.cnf)) verified against both `SLH-DSA-SHA2-256s` and `ML-DSA-87` anchors, plus end-to-end **Chromium 156** compatibility testing with `ML-DSA-87` leaves via the `CACertificates` enterprise policy (see [`docs/CLIENTS.md`](pqc-wallfacer/web-ingress/docs/CLIENTS.md) and [`docs/MIGRATION.md`](pqc-wallfacer/web-ingress/docs/MIGRATION.md)).

---

## Legacy Containerized Apps (`pqc-legacy-apps/`)

Earlier experimental PQC and cryptanalysis containers previously located at the repository root:

- **`dockerfiles/`**: Dockerfiles for a CUDA desktop base (`Dockerfile`), `FindAFactor` prime factorization (`Dockerfile-findafactor`), Open Quantum Safe (OQS) Nginx (`Dockerfile-nginx`), and OQS OpenSSH (`Dockerfile-ssh`).
- **`miscfiles/`**: Legacy Nginx/OpenSSL configuration files (`nginx.conf`, `pqcnginx.conf`, `pqcssl.conf`) and `curveinfo.php`.
- **`runfiles/`**: Entrypoint scripts (`run`, `run-findafactor.sh`, `run-pqc`).

---

## Verification & Test Suites

| Component | Test Command / Suite | Coverage |
| --- | --- | --- |
| Dual-Family PQC Hardening (Rev 2 Phases 1–4) | `python3 -m unittest test_dual_family_hardening.py` (in `pqc-wallfacer/`) | OpenSSL 3.5 containerized verification of `wf-sign`/`wf-verify` v2 (`dual-and`, zero-resign `hash-only`, 4 MiB streaming dual digests, tamper/role/downgrade rejection), `inference-entrypoint.sh` gate, `wf-ca` `SLH-DSA-SHA2-256s` Cold Root A + `ML-KEM-1024` + cross-signing, `wf-keyroll ceremony` 300-dpi PDF round-trip, and `SecP384r1MLKEM1024` / `FrodoKEM-1344` TLS policy |
| Gatekeeper & LLM Firewall | `python3 -m unittest test_gatekeeper` (in `pqc-wallfacer/infrastructure/gatekeeper/`) | 29 unit tests (allow-list, syntax/entropy firewall, gatekeeper decisions) |
| Paper QR Key-Roll | `python3 -m unittest test_paper_keyroll.py` (in `pqc-wallfacer/`) | 15 unit & E2E tests (PDF/QR round-trip, `--allow-secret --seal`, `wf-ca fingerprint`, gateway `verify_pqsk`) |
| OpenVPN Legacy Gateway Option | `python3 -m unittest test_openvpn_gateway.py` (in `pqc-wallfacer/`) | Static/compose hardening, paper-QR OpenVPN key detection, `wf-ca sign-vpn-csr`, fail-closed guards, live E2E `pqc` (UDP/1194 `ML-DSA-87`/`SLH-DSA`/`SecP384r1MLKEM1024`/`tls-crypt-v2` + `ccd-exclusive` + `crl-verify`) and `legacy-compat` (TCP/443 TLS 1.2 + `tls-crypt` v1) tunnels |
| PQC Web Ingress | `./tests/run-tests.sh` (in `pqc-wallfacer/web-ingress/`) | 57 host (`webconf-e2e.sh`) + 36 edge (`edge-e2e.sh`) + 18 Chromium 156 (`chromium-e2e.sh`) + 33 Kubernetes (`k8s-offline.sh` + `validate_k8s.py`) checks |

## License

Licensed under the [GNU General Public License v3.0](LICENSE).


<img width="2560" height="8800" alt="The Wallfacer Manifesto" src="https://github.com/user-attachments/assets/20619ee7-f895-4f00-a567-0e1a4c4ddfec" />
