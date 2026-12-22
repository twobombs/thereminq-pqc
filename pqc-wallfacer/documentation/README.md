# ThereminQ PQC - Wallfacer Enclave Documentation

This directory contains the documentation and architectural blueprints for the Wallfacer enclave, a highly secure, post-quantum cryptographic execution environment.

## Overview

The Wallfacer architecture implements a zero-trust, quantum-resistant enclave designed to safeguard critical application execution, specifically focusing on Large Language Model (LLM) orchestration and autonomous agent workspaces. It enforces strict provenance, authentication, and execution policies.

## Architectural Layers

As detailed in the `wallfacer-architecture-flow.jpeg` schematic and `The_Wallfacer_Doctrine.pdf`, the system is structured into four primary defensive layers:

1. **Layer 1: Dark Perimeter (WireGuard & Rosenpass, or optional OpenVPN)**
   Establishes a quantum-resistant hybrid tunnel using Rosenpass for post-quantum key encapsulation alongside WireGuard. This layer ensures out-of-band key establishment (Classic McEliece / ML-KEM-768) and mutual attestation, protecting against "Harvest Now, Decrypt Later" (HNDL) attacks. When the LoRa / Reticulum radio network is unavailable, denied, or disallowed for private key material, nodes can relay PQC private keys and static keys physically via the **Out-of-Band Paper QR Key-Roll** (`wallfacer/keyroll` / `wallfacer_paper_keyroll.py`). For legacy compliance, TCP/443 firewall traversal, or hosts without the `wireguard` kernel module, `wallfacer/gateway` also provides an opt-in **OpenVPN 2.6** backend (`WF_VPN_BACKEND=openvpn` via `compose.openvpn.yaml`): `pqc` mode (default, TLS 1.3 + `SecP384r1MLKEM1024` + `ML-DSA-87`/`SLH-DSA-SHA2-256s` + `tls-crypt-v2`) and explicit opt-in `legacy-compat` mode (`WF_ALLOW_LEGACY_CRYPTO=1`, isolated OpenSSL config, mandatory 256-bit `tls-crypt-v2`/`tls-crypt`).

2. **Layer 2: Private PQC PKI (Dual-Root & Hash-Only Cold Anchor)**
   Utilizes native OpenSSL 3.5 to enforce `SLH-DSA-SHA2-256s` (FIPS 205, stateless hash-based) as the sole air-gapped enclave cold root (`10y`), issuing a pure `SLH-DSA-SHA2-256s` Enclave Intermediate CA (`3y`) and bumping internal key encapsulation from `ML-KEM-768` ($k=3$) to `ML-KEM-1024` ($k=4$, with optional provider-gated `FrodoKEM-1344` / `HQC` for enclave-internal TLS). For browser-facing web ingress (`pqc-ca`), a single name-constrained `ML-DSA-87` ($k=8$) intermediate is cross-certified under both Cold Root A (`SLH-DSA-SHA2-256s`) and Bridge Root B (`ML-DSA-87`). Both 10-year cold root `SHA3-256` fingerprints and dual artifact public keys are provisioned on numbered A4 QR ceremony sheets via `wf-keyroll ceremony`.

3. **Layer 3: Dual-Family Artifact Provenance Guard (`wf-dual-sig-v2`)**
   Enforces a fail-closed `SLH-DSA-SHA2-256s` + `ML-DSA-87` AND-combiner (`wf-sign` / `wf-verify` v2) over all GGUF model weights, peer bundles, container archives, and configs. Streams multi-gigabyte artifacts in 4 MiB chunks through dual-family digests (`SHA3-256` Keccak sponge + `SHA-512` Merkle-Damgard), embeds both public key `SPKI` DER `SHA3-256` fingerprints inside the canonical ASCII manifest, binds FIPS 204/205 domain-separation context strings (`wf-dual-sig-v2:<role>:<alg>`), and supports zero-resign emergency `WF_VERIFY_POLICY=hash-only` fallback.

4. **Layer 4: Semantic API Gatekeeper & Web Ingress Evaluation**
   Within the enclave, the Gatekeeper unconditionally verifies `policy.json` (`--role config`) at startup and scrutinizes all LLM interactions with allow-lists, syntax/entropy firewalls, and the CPU-hosted Merlin classifier. At the web perimeter, `pqc-eval` grades TLS endpoints across `L0`–`L3`, distinguishing `L3 [LATTICE-ONLY]`, `L3 [MULTI-FAMILY-ROOT]` (verified `SLH-DSA` root-swap agility over a module-lattice session), and `L3 [MULTI-FAMILY]` (≥ 2 PQC families active in the TLS session itself), while flagging low-rank module-lattice deployments (`ML-KEM-512` / `ML-DSA-44`) with `[LOW-RANK-WARN]`.

## Out-of-Band Key Relay Workflow (Radio vs. Paper QR Alternative)

```mermaid
flowchart LR
    Src["Provisioning / Offline Host\n(PQC Private Key: pqsk / SLH-DSA / ML-DSA / ML-KEM-1024)"]
    Choice{"Relay Channel\n(WF_KEY_RELAY)"}
    Radio["LoRa / Reticulum Radio Network\n(188-byte Rosenpass ciphertexts &\nfixed-size envelopes only)"]
    PaperEnc["Air-Gapped Paper QR Encode & Ceremony\n(wf-keyroll encode --allow-secret --seal /\nwf-keyroll ceremony -> A4 QR sheets)"]
    Courier["Physical Transport\n(Sheets + Separate Voice/2nd-Channel\nPassphrase & SHA3-256 Read-Back)"]
    PaperDec["Air-Gapped Paper QR Decode\n(wf-keyroll decode --expect SHA3-256\n--write-checksum -> mode 0600)"]
    Gateway["Wallfacer Enclave & Gateway\n(gateway-entrypoint.sh & wf-verify v2\nfail-closed verification)"]

    Src --> Choice
    Choice -->|"WF_KEY_RELAY=radio\n(on-node rp genkey)"| Radio
    Choice -->|"WF_KEY_RELAY=paper-qr\n(off-radio private key relay)"| PaperEnc
    PaperEnc --> Courier --> PaperDec --> Gateway
    Radio --> Gateway
```

## Key Concepts and Components

*   **Rosenpass**: A post-quantum secure key encapsulation mechanism (Classic McEliece 460896 + Kyber/ML-KEM + 256-bit PSK) used alongside WireGuard at Layer 1.
*   **Paper QR Key-Roll (`wf-keyroll`)**: Air-gapped physical alternative to radio/IP transport for relaying PQC private keys (`--allow-secret --seal`), static public keys, PSKs, and dual-family ceremony records (`wf-keyroll ceremony`) on numbered A4 QR sheets.
*   **`SLH-DSA-SHA2-256s` + `ML-DSA-87` (`wf-dual-sig-v2`)**: Dual-family stateless hash-based (FIPS 205) + high-rank module-lattice ($k=8$, FIPS 204) AND-combiner eliminating correlated single-family provenance risk with zero-resign `hash-only` fallback.
*   **`ML-KEM-1024` & `FrodoKEM-1344`**: High-rank ($k=4$) internal KEM baseline (`SecP384r1MLKEM1024`) paired with staged provider-gated `FrodoKEM-1344` (unstructured LWE, ISO/IEC 18033-2 Amd 2:2026) and secondary `HQC` for enclave-internal TLS agility.

## Relevant Academic Context

The underlying cryptographic and networking principles of the Wallfacer architecture are grounded in contemporary research in Post-Quantum Cryptography (PQC). For further reading on the related theoretical frameworks, consider the following academic publications:

*   **[PQC-Enhanced QKD Networks: A Layered Approach](https://arxiv.org/abs/2604.05599)**: Discusses layered approaches to quantum-safe networking which parallels our Layer 1 design.
*   **[Signature Placement in Post-Quantum TLS Certificate Hierarchies: An Experimental Study of ML-DSA and SLH-DSA in TLS 1.3 Authentication](https://arxiv.org/abs/2604.06100)**: Explores the practical deployment of ML-DSA signatures in certificate hierarchies, directly relevant to Layer 2.
*   **[Towards Post-Quantum Secure Pharmacovigilance with ML-KEM and ML-DSA](https://arxiv.org/abs/2606.09412)**: Provides context on integrating ML-KEM and ML-DSA for strict security and authentication.
*   **[From Public-Key Linting to Operational Post-Quantum X.509 Assurance for ML-KEM and ML-DSA: Registry-Driven Policy, Mutation-Based Evaluation, and Import Validation](https://arxiv.org/abs/2604.17003)**: Discusses ML-KEM and ML-DSA validation, relevant to our PKI and provenance layers.
