<img width="2752" height="1536" alt="11053" src="https://github.com/user-attachments/assets/85977c28-6ea9-41fe-b1e5-32d532f18a8f" />

# Wallfacer PQC Enclave (`pqc-wallfacer`)

Zero-trust, post-quantum cryptographic enclave for safeguarded LLM inference and autonomous agent workspaces.

## Components

- **[`documentation/`](documentation/README.md)** — Architectural doctrine, blueprints, and the four-layer security model (Dark Perimeter, Dual-Root PQC PKI, Dual-Family Artifact Provenance Guard, Semantic API Gatekeeper), plus [`Wallfacer Dual-Family PQC Hardening Recommendation (Rev 2).pdf`](Wallfacer%20Dual-Family%20PQC%20Hardening%20Recommendation%20%28Rev%202%29.pdf).
- **[`infrastructure/`](infrastructure/README.md)** — Hardened Docker images (`base`, `pki`, `keyroll`, `gateway`, `gatekeeper`, `inference`, `ui`, `ui-door`), `wf-sign` / `wf-verify` v2 (`wf-dual-sig-v2` `SLH-DSA-SHA2-256s` + `ML-DSA-87` AND-combiner with `hash-only` emergency fallback), `wf-ca` (`SLH-DSA-SHA2-256s` sole enclave cold root + `ML-KEM-1024` + `sign-vpn-csr`), optional OpenVPN 2.6 legacy gateway backend (`compose.openvpn.yaml`, `pqc` / opt-in `legacy-compat`), `wf-tls-policy` (staged `FrodoKEM-1344` / `HQC`), `compose.yaml`, and build scripts.
- **[`web-ingress/`](web-ingress/README.md)** — Dual certificate stack (classical + high-rank `ML-DSA-87`) migration for existing nginx / Apache websites and Kubernetes ingress: cross-certified dual-root web PKI (`pqc-ca` under `SLH-DSA-SHA2-256s` Cold Root A + `ML-DSA-87` Bridge Root B), family-diversity & rank evaluator (`pqc-eval` `L3 [LATTICE-ONLY]` / `L3 [MULTI-FAMILY-ROOT]` / `L3 [MULTI-FAMILY]` / `[LOW-RANK-WARN]`), config migration with rollback (`pqc-webconf`), edge proxy images, and manifests.
- **[`wallfacer_paper_keyroll.py`](wallfacer_paper_keyroll.py)** ([guide](README-paper-keyroll.md)) — Out-of-band A4 paper QR code key-roll (`wf-keyroll`), providing an air-gapped physical alternative to the LoRa / Reticulum radio network for relaying PQC private keys (`--allow-secret --seal`), Rosenpass static keys, PSKs, and dual-family cold root + artifact public key ceremony sheets (`wf-keyroll ceremony`).

