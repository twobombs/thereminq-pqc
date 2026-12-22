#!/usr/bin/env python3
"""
wallfacer_paper_keyroll.py : Wallfacer out-of-band paper key-roll

Prints a post-quantum key (static public key, PSK, or PQC private key) as a
numbered set of QR codes on A4 paper, and reassembles the exact key file from
scans of that paper.

Context (ThereminQ-PQC, pqc-wallfacer):
  Provides a physical, air-gapped paper QR alternative to the LoRa / Reticulum
  radio network (and IP) for relaying post-quantum keys into the enclave
  workflow:
    - Classic McEliece 460896 static public keys (524,160 bytes) never cross
      the wire or radio link; radio only carries 188-byte Rosenpass ciphertexts
      and fixed-size envelopes inside the 500-byte payload.
    - PQC private keys (Classic McEliece pqsk, ML-DSA-87, ML-KEM-768/1024,
      SLH-DSA-SHA2-256s, PKCS#8 PEM) can be relayed off-radio on 2 A4 sheets
      using --allow-secret, optionally passphrase-sealed with AES-256-GCM +
      scrypt (--seal).
    - Dual-family offline ceremony sheets (ceremony) verify exact X.509 / SPKI
      algorithms and record canonical DER SHA3-256 fingerprints (X.509 DER for
      cold roots, SPKI DER for artifact public keys) matching wf-sign/wf-verify
      manifests, wf-ca, and pqc-ca trust.

Commands
  encode    key file            -> PDF key-roll (plus optional per-frame PNGs)
  decode    scans / text dumps  -> byte-identical key file, SHA3-256 verified
  verify    scans / text dumps  -> dry-run integrity/fingerprint check (no write)
  ceremony  dual roots + pubs   -> verified A4 ceremony sheet & QR frames
  psk       new random PSK file (32 bytes default) for the envelope layer

Frame format (QR alphanumeric mode, scanner-safe, RFC 9285 Base45 payload)
  WFK1:<KID>:<IDX>:<TOT>:<CRC32>:<BASE45>
  KID   first 8 hex of SHA3-256(framed payload), uppercase
  IDX   0000 = manifest frame, 0001..TOT = data frames
  CRC32 of the decoded payload bytes of that frame

Dependencies
  encode : segno, reportlab (plus cryptography when using --seal)
  decode : zxing-cpp + pillow (dense v40 sheets), opencv-python-headless as
           fallback, poppler-utils for PDF input, cryptography for sealed rolls
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

MAGIC = "WFK1"
HEADER_LEN = len(MAGIC) + 1 + 8 + 1 + 4 + 1 + 4 + 1 + 8 + 1  # 33 chars

SEAL_MAGIC = b"WFSEAL1\x00"
SEAL_HEADER_FMT = ">8sBBBB16s12s"
SEAL_HEADER_LEN = struct.calcsize(SEAL_HEADER_FMT)  # 40 bytes
SEAL_SCRYPT_LOG2_N = 15  # N = 32768
SEAL_SCRYPT_R = 8
SEAL_SCRYPT_P = 1

# Known raw key sizes, for labelling and for guarding private keys.
KEY_TYPES = {
    524160: ("Classic McEliece 460896 public key (Rosenpass static)", "public"),
    261120: ("Classic McEliece 348864 public key", "public"),
    1044992: ("Classic McEliece 6688128 public key", "public"),
    1047319: ("Classic McEliece 6960119 public key", "public"),
    1357824: ("Classic McEliece 8192128 public key", "public"),
    1184: ("ML-KEM-768 public key", "public"),
    1568: ("ML-KEM-1024 public key", "public"),
    1952: ("ML-DSA-65 public key", "public"),
    2592: ("ML-DSA-87 public key", "public"),
    13608: ("Classic McEliece 460896 SECRET key", "secret-key"),
    6492: ("Classic McEliece 348864 SECRET key", "secret-key"),
    13932: ("Classic McEliece 6688128 SECRET key", "secret-key"),
    13948: ("Classic McEliece 6960119 SECRET key", "secret-key"),
    14120: ("Classic McEliece 8192128 SECRET key", "secret-key"),
    2400: ("ML-KEM-768 SECRET key", "secret-key"),
    3168: ("ML-KEM-1024 SECRET key", "secret-key"),
    4032: ("ML-DSA-65 SECRET key", "secret-key"),
    4896: ("ML-DSA-87 SECRET key", "secret-key"),
    128: ("SLH-DSA-SHA2-256s SECRET key", "secret-key"),
    32: ("256-bit pre-shared key", "psk"),
    64: ("512-bit pre-shared key", "psk"),
}

# NIST PQC DER OID encodings for identifying OpenSSL 3.5 PEM keys & X.509 certificates.
PEM_PQC_OIDS = (
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13", "ML-DSA-87"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12", "ML-DSA-65"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11", "ML-DSA-44"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x03", "ML-KEM-1024"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02", "ML-KEM-768"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x01", "ML-KEM-512"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x18", "SLH-DSA-SHA2-256s"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x19", "SLH-DSA-SHA2-256f"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1e", "SLH-DSA-SHAKE-256s"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1f", "SLH-DSA-SHAKE-256f"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x14", "SLH-DSA-SHA2-128s"),
    (b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x16", "SLH-DSA-SHA2-192s"),
)
PEM_PQC_OID_MAP = dict(PEM_PQC_OIDS)

CLASS_LABEL = {
    "public": "RESTRICTED : public key, keep off the wire (initiator deniability)",
    "psk": "SECRET : symmetric key material, destroy after enrolment",
    "secret-key": "SECRET : PQC private key material (paper QR relay — off radio/IP)",
    "unknown": "RESTRICTED : unclassified key material",
}


# ------------------------------------------------------ PEM & ASN.1 DER ---
def extract_single_pem(data: bytes):
    """If data contains exactly one valid PEM block, return (label, der_bytes); else None."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    blocks = []
    cur_label = None
    cur_body = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("-----BEGIN ") and line.endswith("-----"):
            if cur_label is not None:
                return None
            cur_label = line[len("-----BEGIN "):-len("-----")]
            if not cur_label:
                return None
            cur_body = []
        elif line.startswith("-----END ") and line.endswith("-----"):
            end_label = line[len("-----END "):-len("-----")]
            if cur_label is None or end_label != cur_label:
                return None
            try:
                der = base64.b64decode("".join(cur_body), validate=True)
            except Exception:
                return None
            if not der:
                return None
            blocks.append((cur_label, der))
            cur_label = None
            cur_body = []
        elif cur_label is not None:
            if line:
                cur_body.append(line)
    if cur_label is not None or len(blocks) != 1:
        return None
    return blocks[0]


def _der_read_tlv(buf: bytes, offset: int) -> tuple:
    """Read one ASN.1 DER Tag-Length-Value at offset -> (tag, value_bytes, next_offset)."""
    if offset + 2 > len(buf):
        raise ValueError("truncated ASN.1 DER TLV")
    tag = buf[offset]
    lb = buf[offset + 1]
    if lb < 0x80:
        length = lb
        vstart = offset + 2
    else:
        nlen = lb & 0x7F
        if nlen == 0 or nlen > 4 or offset + 2 + nlen > len(buf):
            raise ValueError("invalid ASN.1 DER length")
        length = int.from_bytes(buf[offset + 2:offset + 2 + nlen], "big")
        vstart = offset + 2 + nlen
    vend = vstart + length
    if vend > len(buf):
        raise ValueError("ASN.1 DER value exceeds buffer")
    return tag, buf[vstart:vend], vend


def _der_alg_id_oid_tlv(alg_seq_val: bytes) -> bytes:
    """Extract raw OID TLV bytes from an ASN.1 AlgorithmIdentifier SEQUENCE body."""
    tag, val, _ = _der_read_tlv(alg_seq_val, 0)
    if tag != 0x06 or len(val) >= 0x80:
        raise ValueError("AlgorithmIdentifier missing OBJECT IDENTIFIER")
    return bytes((0x06, len(val))) + val


def parse_spki_algorithm(der: bytes) -> str:
    """Strictly parse SubjectPublicKeyInfo DER and return the NIST PQC algorithm name (or '')."""
    tag, outer, end = _der_read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("SubjectPublicKeyInfo is not a single DER SEQUENCE")
    tag_alg, alg_val, pos = _der_read_tlv(outer, 0)
    if tag_alg != 0x30:
        raise ValueError("SubjectPublicKeyInfo missing AlgorithmIdentifier SEQUENCE")
    tag_key, _, pos = _der_read_tlv(outer, pos)
    if tag_key != 0x03 or pos != len(outer):
        raise ValueError("SubjectPublicKeyInfo missing subjectPublicKey BIT STRING")
    oid_tlv = _der_alg_id_oid_tlv(alg_val)
    return PEM_PQC_OID_MAP.get(oid_tlv, "")


def parse_x509_info(der: bytes) -> dict:
    """Strictly parse X.509 Certificate DER and extract PQC algorithms plus root-CA
    structural properties (issuer == subject, basicConstraints CA:TRUE, keyUsage
    keyCertSign, SKI, and AKI keyIdentifier)."""
    tag, cert_val, end = _der_read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("X.509 certificate is not a single DER SEQUENCE")
    t_tbs, tbs_val, pos = _der_read_tlv(cert_val, 0)
    t_sigalg, sigalg_val, pos = _der_read_tlv(cert_val, pos)
    t_sigval, _, pos = _der_read_tlv(cert_val, pos)
    if t_tbs != 0x30 or t_sigalg != 0x30 or t_sigval != 0x03 or pos != len(cert_val):
        raise ValueError("malformed X.509 Certificate top-level structure")
    outer_sig_oid = _der_alg_id_oid_tlv(sigalg_val)

    # Walk tbsCertificate: [0] version?, serialNumber, signature, issuer, validity, subject, spki, [1..3]?
    p = 0
    t, _, nxt = _der_read_tlv(tbs_val, p)
    if t == 0xA0:  # optional explicit version
        p = nxt
    t_ser, _, p = _der_read_tlv(tbs_val, p)
    t_tsig, tsig_val, p = _der_read_tlv(tbs_val, p)
    t_iss, iss_val, p = _der_read_tlv(tbs_val, p)
    t_val, _, p = _der_read_tlv(tbs_val, p)
    t_sub, sub_val, p = _der_read_tlv(tbs_val, p)
    t_spki, spki_val, p = _der_read_tlv(tbs_val, p)
    if (t_ser, t_tsig, t_iss, t_val, t_sub, t_spki) != (0x02, 0x30, 0x30, 0x30, 0x30, 0x30):
        raise ValueError("malformed X.509 tbsCertificate fields")
    if _der_alg_id_oid_tlv(tsig_val) != outer_sig_oid:
        raise ValueError("X.509 tbsCertificate.signature does not match Certificate.signatureAlgorithm")

    t_pkalg, pkalg_val, _ = _der_read_tlv(spki_val, 0)
    if t_pkalg != 0x30:
        raise ValueError("X.509 subjectPublicKeyInfo missing AlgorithmIdentifier")
    spki_oid = _der_alg_id_oid_tlv(pkalg_val)

    is_ca = False
    has_key_usage = False
    key_cert_sign = False
    ski = None
    aki = None

    while p < len(tbs_val):
        et, ev, p = _der_read_tlv(tbs_val, p)
        if et in (0x81, 0x82):  # issuerUniqueID / subjectUniqueID
            continue
        if et != 0xA3:
            raise ValueError(f"unexpected optional tag 0x{et:02x} in X.509 tbsCertificate")
        seq_t, exts_val, seq_end = _der_read_tlv(ev, 0)
        if seq_t != 0x30 or seq_end != len(ev):
            raise ValueError("malformed X.509 extensions SEQUENCE")
        ep = 0
        while ep < len(exts_val):
            xt, xv, ep = _der_read_tlv(exts_val, ep)
            if xt != 0x30:
                raise ValueError("malformed X.509 Extension SEQUENCE")
            oid_t, oid_v, xpos = _der_read_tlv(xv, 0)
            if oid_t != 0x06 or len(oid_v) >= 0x80:
                raise ValueError("X.509 Extension missing OBJECT IDENTIFIER")
            ext_oid = bytes((0x06, len(oid_v))) + oid_v
            nt, nv, xpos = _der_read_tlv(xv, xpos)
            if nt == 0x01:  # optional critical BOOLEAN
                nt, nv, xpos = _der_read_tlv(xv, xpos)
            if nt != 0x04 or xpos != len(xv):
                raise ValueError("X.509 Extension missing extnValue OCTET STRING")

            if ext_oid == b"\x06\x03\x55\x1d\x13":  # basicConstraints (2.5.29.19)
                bc_t, bc_val, bc_end = _der_read_tlv(nv, 0)
                if bc_t != 0x30 or bc_end != len(nv):
                    raise ValueError("malformed basicConstraints extension")
                if bc_val:
                    bt, bv, _ = _der_read_tlv(bc_val, 0)
                    if bt == 0x01 and len(bv) == 1 and bv[0] != 0:
                        is_ca = True
            elif ext_oid == b"\x06\x03\x55\x1d\x0f":  # keyUsage (2.5.29.15)
                has_key_usage = True
                ku_t, ku_val, ku_end = _der_read_tlv(nv, 0)
                if ku_t != 0x03 or ku_end != len(nv) or len(ku_val) < 1:
                    raise ValueError("malformed keyUsage extension")
                unused = ku_val[0]
                if unused > 7:
                    raise ValueError("malformed keyUsage BIT STRING")
                total_bits = (len(ku_val) - 1) * 8 - unused
                if len(ku_val) >= 2 and total_bits >= 6 and (ku_val[1] & 0x04):
                    key_cert_sign = True
            elif ext_oid == b"\x06\x03\x55\x1d\x0e":  # subjectKeyIdentifier (2.5.29.14)
                ski_t, ski_val, ski_end = _der_read_tlv(nv, 0)
                if ski_t != 0x04 or ski_end != len(nv):
                    raise ValueError("malformed subjectKeyIdentifier extension")
                ski = ski_val
            elif ext_oid == b"\x06\x03\x55\x1d\x23":  # authorityKeyIdentifier (2.5.29.35)
                aki_t, aki_seq, aki_end = _der_read_tlv(nv, 0)
                if aki_t != 0x30 or aki_end != len(nv):
                    raise ValueError("malformed authorityKeyIdentifier extension")
                ap = 0
                while ap < len(aki_seq):
                    at, av, ap = _der_read_tlv(aki_seq, ap)
                    if at == 0x80:  # [0] IMPLICIT KeyIdentifier
                        aki = av

    return {
        "subject_alg": PEM_PQC_OID_MAP.get(spki_oid, ""),
        "sig_alg": PEM_PQC_OID_MAP.get(outer_sig_oid, ""),
        "is_self_issued": iss_val == sub_val,
        "is_ca": is_ca,
        "has_key_usage": has_key_usage,
        "key_cert_sign": key_cert_sign,
        "ski": ski,
        "aki": aki,
    }


def parse_x509_algorithms(der: bytes) -> tuple:
    """Strictly parse X.509 Certificate DER -> (subject_pk_alg, outer_sig_alg)."""
    info = parse_x509_info(der)
    return info["subject_alg"], info["sig_alg"]


def _pem_pqc_alg(data: bytes, is_cert: bool = False) -> str:
    """Identify NIST PQC algorithm OID(s) inside a PEM block, if present."""
    pem = extract_single_pem(data)
    if pem is not None:
        label, der = pem
        if label == "CERTIFICATE":
            try:
                subj_alg, sig_alg = parse_x509_algorithms(der)
                if subj_alg and sig_alg and sig_alg != subj_alg:
                    return f"{subj_alg} (signed by {sig_alg})"
                if subj_alg:
                    return subj_alg
                if sig_alg:
                    return sig_alg
            except ValueError:
                pass
        elif label == "PUBLIC KEY":
            try:
                alg = parse_spki_algorithm(der)
                if alg:
                    return alg
            except ValueError:
                pass
    else:
        lines = [
            ln.strip() for ln in data.splitlines()
            if ln.strip() and not ln.strip().startswith(b"-----")
        ]
        try:
            der = base64.b64decode(b"".join(lines), validate=False)
        except Exception:
            return ""
    hits = []
    for oid, name in PEM_PQC_OIDS:
        pos = der.find(oid)
        if pos != -1:
            hits.append((pos, name))
    if not hits:
        return ""
    hits.sort(key=lambda x: x[0])
    if is_cert and len(hits) >= 2:
        sig_alg, subj_alg = hits[0][1], hits[-1][1]
        if sig_alg != subj_alg:
            return f"{subj_alg} (signed by {sig_alg})"
    return hits[-1][1] if is_cert else hits[0][1]


def detect_key_type(data: bytes) -> tuple:
    """Return (human label, class) for raw PQC keys, PSKs, or OpenSSL PEM keys."""
    stripped = data.lstrip()
    if stripped.startswith(b"-----BEGIN "):
        first = stripped.splitlines()[0]
        is_cert = b"CERTIFICATE" in first
        alg = _pem_pqc_alg(stripped, is_cert=is_cert)
        prefix = f"{alg} " if alg else "PEM "
        if b"ENCRYPTED PRIVATE KEY" in first:
            return (f"{prefix}encrypted private key (PKCS#8)", "secret-key")
        if b"PRIVATE KEY" in first:
            return (f"{prefix}SECRET key (PEM)", "secret-key")
        if b"PUBLIC KEY" in first:
            return (f"{prefix}public key (PEM)", "public")
        if is_cert:
            return (f"{prefix}X.509 certificate (PEM)", "public")
    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(b"#"):
            continue
        if line.startswith(b"-----BEGIN OpenVPN "):
            if b"OpenVPN tls-crypt-v2 server key" in line:
                return ("OpenVPN tls-crypt-v2 server SECRET key", "secret-key")
            if b"OpenVPN tls-crypt-v2 client key" in line:
                return ("OpenVPN tls-crypt-v2 client SECRET key", "secret-key")
            if b"OpenVPN Static key V1" in line:
                return ("OpenVPN tls-crypt static SECRET key (V1)", "secret-key")
            return ("OpenVPN SECRET key", "secret-key")
        break
    return KEY_TYPES.get(len(data), (f"{len(data)}-byte key material", "unknown"))


# ---------------------------------------------------------------- sealing --
def _derive_seal_key(passphrase: str, salt: bytes, log2_n: int, r: int, p: int) -> bytes:
    n = 1 << log2_n
    maxmem = max(64 * 1024 * 1024, 256 * r * n)
    return hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=32
    )


def seal_payload(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt key bytes for physical paper relay using scrypt + AES-256-GCM."""
    if not passphrase:
        raise ValueError("Passphrase for --seal must not be empty")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "Sealed paper key-rolls require the 'cryptography' package "
            "(pip install cryptography)"
        ) from exc
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = struct.pack(
        SEAL_HEADER_FMT, SEAL_MAGIC, SEAL_SCRYPT_LOG2_N, SEAL_SCRYPT_R, SEAL_SCRYPT_P,
        0, salt, nonce
    )
    key = _derive_seal_key(passphrase, salt, SEAL_SCRYPT_LOG2_N, SEAL_SCRYPT_R, SEAL_SCRYPT_P)
    ct = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ct


def is_sealed_payload(data: bytes) -> bool:
    return len(data) >= SEAL_HEADER_LEN + 16 and data[:len(SEAL_MAGIC)] == SEAL_MAGIC


def unseal_payload(blob: bytes, passphrase: str) -> bytes:
    """Verify and decrypt a WFSEAL1 paper key-roll envelope."""
    if not is_sealed_payload(blob):
        raise ValueError("Input is not a WFSEAL1 sealed payload")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "Decoding a sealed paper key-roll requires the 'cryptography' package "
            "(pip install cryptography)"
        ) from exc
    header = blob[:SEAL_HEADER_LEN]
    magic, log2_n, r, p, reserved, salt, nonce = struct.unpack(SEAL_HEADER_FMT, header)
    if magic != SEAL_MAGIC or reserved != 0 or not (10 <= log2_n <= 20) or r == 0 or p == 0:
        raise ValueError("Malformed WFSEAL1 header")
    key = _derive_seal_key(passphrase, salt, log2_n, r, p)
    return AESGCM(key).decrypt(nonce, blob[SEAL_HEADER_LEN:], header)


def resolve_passphrase(args, confirm: bool = False) -> str:
    """Read passphrase from --passphrase-file, --passphrase-env, or TTY prompt."""
    if getattr(args, "passphrase_file", None):
        with open(args.passphrase_file, "r", encoding="utf-8") as fh:
            pw = fh.read().rstrip("\r\n")
        if not pw:
            sys.exit(f"Passphrase file {args.passphrase_file} is empty")
        return pw
    if getattr(args, "passphrase_env", None):
        pw = os.environ.get(args.passphrase_env, "")
        if not pw:
            sys.exit(f"Environment variable {args.passphrase_env} is unset or empty")
        return pw
    if not sys.stdin.isatty():
        sys.exit("Passphrase required: supply --passphrase-file or --passphrase-env")
    pw = getpass.getpass("Paper key-roll passphrase: ")
    if not pw:
        sys.exit("Passphrase must not be empty")
    if confirm:
        pw2 = getpass.getpass("Confirm passphrase: ")
        if pw != pw2:
            sys.exit("Passphrases do not match")
    return pw


def write_secret_file(path: str, data: bytes, mode: int = 0o600):
    """Write key material atomically with restrictive permissions from creation."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp_path = os.path.join(parent, f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- Base45 ---
B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
B45_INV = {c: i for i, c in enumerate(B45)}


def b45encode(data: bytes) -> str:
    out = []
    for i in range(0, len(data) - 1, 2):
        n = data[i] * 256 + data[i + 1]
        n, c = divmod(n, 45)
        e, d = divmod(n, 45)
        out += [B45[c], B45[d], B45[e]]
    if len(data) % 2:
        d, c = divmod(data[-1], 45)
        out += [B45[c], B45[d]]
    return "".join(out)


def b45decode(s: str) -> bytes:
    out = bytearray()
    vals = [B45_INV[c] for c in s]
    for i in range(0, len(vals), 3):
        chunk = vals[i:i + 3]
        if len(chunk) == 3:
            n = chunk[0] + chunk[1] * 45 + chunk[2] * 2025
            if n > 0xFFFF:
                raise ValueError("base45 triplet out of range")
            out += bytes((n >> 8, n & 0xFF))
        elif len(chunk) == 2:
            n = chunk[0] + chunk[1] * 45
            if n > 0xFF:
                raise ValueError("base45 pair out of range")
            out.append(n)
        else:
            raise ValueError("dangling base45 character")
    return bytes(out)


# ---------------------------------------------------------------- framing --
def fingerprint(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest().upper()


def canonical_fingerprint(data: bytes) -> tuple:
    """Return (SHA3-256 hex, scope) using ASN.1 DER bytes for single PEM PUBLIC KEY /
    CERTIFICATE blocks (matching wf-sign/wf-verify SPKI DER, wf-ca, and pqc-ca) and raw bytes
    for binary keys, PSKs, private keys, or multi-block files."""
    pem = extract_single_pem(data)
    if pem is not None:
        label, der = pem
        if label == "PUBLIC KEY":
            return fingerprint(der), "SPKI DER"
        if label == "CERTIFICATE":
            return fingerprint(der), "X.509 DER"
    return fingerprint(data), "raw"


def fp_groups(fp: str, per_line: int = 8) -> list:
    groups = [fp[i:i + 4] for i in range(0, len(fp), 4)]
    return [" ".join(groups[i:i + per_line]) for i in range(0, len(groups), per_line)]


def make_frame(kid: str, idx: int, tot: int, payload: bytes) -> str:
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return f"{MAGIC}:{kid}:{idx:04d}:{tot:04d}:{crc:08X}:{b45encode(payload)}"


def parse_frame(text: str):
    text = text.strip()
    if not text.startswith(MAGIC + ":") or len(text) < HEADER_LEN:
        return None
    try:
        _, kid, idx, tot, crc, body = text.split(":", 5)
        payload = b45decode(body)
    except (ValueError, KeyError):
        return None
    if zlib.crc32(payload) & 0xFFFFFFFF != int(crc, 16):
        return None
    return kid, int(idx), int(tot), payload


def qr_capacity(version: int, ecc: str) -> int:
    import segno
    lo, hi = 1, 8000
    while lo < hi:
        mid = (lo + hi + 1) // 2
        try:
            segno.make("A" * mid, version=version, error=ecc,
                       mode="alphanumeric", boost_error=False)
            lo = mid
        except Exception:
            hi = mid - 1
    return lo


def build_frames(data: bytes, label: str, klass: str, version: int, ecc: str,
                 sealed: bool = False, key_sha3_256: str = "", key_len: int = 0,
                 capacity: int = 0, der_sha3_256: str = "", der_scope: str = ""):
    cap = capacity or qr_capacity(version, ecc)
    per_frame = ((cap - HEADER_LEN) // 3) * 2
    chunks = [data[i:i + per_frame] for i in range(0, len(data), per_frame)]
    tot = len(chunks)
    fp = fingerprint(data)
    kid = fp[:8]
    manifest = {
        "v": 1, "type": label, "class": klass, "len": len(data),
        "sha3_256": fp, "chunk": per_frame, "frames": tot,
        "qr": f"{version}-{ecc}", "relay": "paper-qr",
    }
    if der_sha3_256 and der_scope and der_scope != "raw":
        manifest["der_sha3_256"] = der_sha3_256
        manifest["der_scope"] = der_scope
    if sealed:
        manifest["sealed"] = True
        manifest["cipher"] = "scrypt-aes-256-gcm"
        if key_len:
            manifest["key_len"] = key_len
        if key_sha3_256:
            manifest["key_sha3_256"] = key_sha3_256
    frames = [make_frame(kid, 0, tot, json.dumps(manifest, separators=(",", ":")).encode())]
    frames += [make_frame(kid, i + 1, tot, c) for i, c in enumerate(chunks)]
    return frames, manifest


# ---------------------------------------------------------------- PDF ------
def draw_qr(c, text: str, x: float, y: float, size: float, version: int, ecc: str):
    """Vector QR, bottom-left corner at (x, y), side length size (points).
    version None lets segno pick the smallest symbol; full frames still land
    on the requested version because the chunk size was derived from it."""
    import segno
    qr = segno.make(text, version=version, error=ecc, mode="alphanumeric",
                    boost_error=False)
    matrix = qr.matrix
    n = len(matrix)
    quiet = 4
    mod = size / (n + 2 * quiet)
    c.setFillColorRGB(0, 0, 0)
    for r, row in enumerate(matrix):
        col = 0
        while col < n:
            if row[col] & 1:
                start = col
                while col < n and row[col] & 1:
                    col += 1
                c.rect(x + (quiet + start) * mod,
                       y + size - (quiet + r + 1) * mod,
                       (col - start) * mod, mod, stroke=0, fill=1)
            else:
                col += 1


def write_pdf(path: str, frames: list, manifest: dict, version: int, ecc: str,
              cols: int, rows: int, node: str):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas

    W, H = A4
    margin = 12 * mm
    head = 16 * mm
    foot = 10 * mm
    cell_w = (W - 2 * margin) / cols
    cell_h = (H - 2 * margin - head - foot) / rows
    label_h = 7 * mm
    qsize = min(cell_w - 4 * mm, cell_h - label_h - 2 * mm)

    kid = manifest["sha3_256"][:8]
    tot = manifest["frames"]
    per_page = cols * rows
    data_pages = -(-tot // per_page)
    pages = data_pages + 1
    klass_line = CLASS_LABEL.get(manifest["class"], CLASS_LABEL["unknown"])
    sealed = bool(manifest.get("sealed"))
    der_scope = manifest.get("der_scope", "")
    verify_fp = manifest.get("der_sha3_256") or manifest.get("key_sha3_256", manifest["sha3_256"])

    c = canvas.Canvas(path, pagesize=A4)
    c.setTitle(f"Wallfacer key-roll {kid}")
    c.setAuthor("ThereminQ-PQC wallfacer_paper_keyroll.py")

    def header_footer(page_no: int, title: str):
        c.setFont("Helvetica-Bold", 11)
        c.drawString(margin, H - margin - 5 * mm, title)
        c.setFont("Helvetica", 8)
        c.drawString(margin, H - margin - 10 * mm, klass_line)
        c.drawRightString(W - margin, H - margin - 5 * mm, f"KID {kid}")
        c.drawRightString(W - margin, H - margin - 10 * mm, f"Sheet {page_no} / {pages}")
        c.setLineWidth(0.5)
        c.line(margin, H - margin - head + 2 * mm, W - margin, H - margin - head + 2 * mm)
        c.line(margin, margin + foot - 2 * mm, W - margin, margin + foot - 2 * mm)
        c.setFont("Courier", 7)
        fp_tag = "ROLL SHA3-256 " if (sealed or der_scope) else "SHA3-256 "
        c.drawString(margin, margin + 2 * mm,
                     fp_tag + manifest["sha3_256"][:32] + " " + manifest["sha3_256"][32:])
        c.drawRightString(W - margin, margin + 2 * mm, "WFK1 paper QR relay (off radio/IP)")

    # Cover sheet
    header_footer(1, "WALLFACER OUT-OF-BAND PAPER QR KEY-ROLL")
    y = H - margin - head - 6 * mm
    len_desc = (
        f"{manifest['key_len']:,} bytes key ({manifest['len']:,} bytes sealed)"
        if sealed and manifest.get("key_len")
        else f"{manifest['len']:,} bytes"
    )
    prot_desc = (
        f"SEALED ({manifest.get('cipher', 'scrypt-aes-256-gcm')}) — passphrase required"
        if sealed
        else "Unencrypted — guard sheets physically"
    )
    rows_info = [
        ("Key type", manifest["type"]),
        ("Length", len_desc),
        ("Relay channel", "Paper QR code (air-gapped alternative to radio/IP)"),
        ("Protection", prot_desc),
        ("Node / owner", node or "-"),
        ("Data frames", f"{tot} (frame 0000 is the manifest, below)"),
        ("Frame payload", f"{manifest['chunk']:,} bytes, Base45, CRC32 per frame"),
        ("QR symbol", f"version {version}, ECC {ecc}, alphanumeric mode"),
        ("Layout", f"{cols} x {rows} per sheet, {data_pages} data sheets"),
    ]
    c.setFont("Helvetica", 10)
    for k, v in rows_info:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(margin, y, k)
        c.setFont("Helvetica", 10)
        c.drawString(margin + 38 * mm, y, v)
        y -= 5.5 * mm
    y -= 2.5 * mm
    c.setFont("Helvetica-Bold", 10)
    scope_tag = f" ({der_scope})" if der_scope else ""
    fp_heading = (
        f"Key SHA3-256{scope_tag} fingerprint (verified after unseal; read back on second channel)"
        if sealed
        else f"SHA3-256{scope_tag} fingerprint (read back by voice or second channel)"
    )
    c.drawString(margin, y, fp_heading)
    y -= 6 * mm
    c.setFont("Courier-Bold", 12)
    for line in fp_groups(verify_fp):
        c.drawString(margin, y, line)
        y -= 6 * mm
    y -= 4 * mm
    msize = min(80 * mm, y - margin - foot - 40 * mm)
    draw_qr(c, frames[0], margin, y - msize, msize, None, "M")
    c.setFont("Helvetica", 8)
    c.drawString(margin, y - msize - 4 * mm, "Frame 0000 : manifest")
    bx = margin + msize + 8 * mm
    by = y - 4 * mm
    c.setFont("Helvetica-Bold", 10)
    c.drawString(bx, by, "Handling")
    c.setFont("Helvetica", 9)
    handling = [
        "1. Verify the fingerprint with the sender before use.",
        "2. Scan every sheet; order does not matter.",
        "3. Rebuild:  wf-keyroll decode <scans> -o key --expect <SHA3>",
        "4. Passphrase travels separately from these sheets." if sealed
        else "4. Decoder refuses any SHA3-256 mismatch.",
        "5. Shred all sheets after enrolment is confirmed.",
        "6. Never transmit this key over radio or IP.",
    ]
    for line in handling:
        by -= 5 * mm
        c.drawString(bx, by, line)
    c.showPage()

    # Data sheets
    data_frames = frames[1:]
    for p in range(data_pages):
        header_footer(p + 2, f"KEY-ROLL DATA  frames {p * per_page + 1:04d}"
                             f"..{min((p + 1) * per_page, tot):04d} of {tot:04d}")
        for k in range(per_page):
            i = p * per_page + k
            if i >= tot:
                break
            r, col = divmod(k, cols)
            cx = margin + col * cell_w + (cell_w - qsize) / 2
            cy = H - margin - head - (r + 1) * cell_h + label_h
            draw_qr(c, data_frames[i], cx, cy, qsize, None, ecc)
            crc = data_frames[i].split(":")[4]
            c.setFont("Courier-Bold", 8)
            c.drawCentredString(cx + qsize / 2, cy - 3.5 * mm,
                                f"{i + 1:04d}/{tot:04d}  CRC {crc}")
        c.showPage()
    c.save()
    return pages


# ---------------------------------------------------------------- decode ---
def read_qr_texts(path: str) -> list:
    """Return all QR payload strings found in an image, PDF or text dump."""
    low = path.lower()
    if low.endswith((".txt", ".log", ".csv")):
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return [ln.strip() for ln in fh if ln.strip()]
    if low.endswith(".pdf"):
        if not shutil.which("pdftoppm"):
            sys.exit("PDF input needs pdftoppm (poppler-utils)")
        out = []
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["pdftoppm", "-r", "300", "-gray", "-png", path,
                            os.path.join(td, "p")], check=True)
            for f in sorted(os.listdir(td)):
                out += read_qr_texts(os.path.join(td, f))
        return out
    try:
        import zxingcpp
        from PIL import Image
        img = Image.open(path).convert("L")
        return [r.text for r in zxingcpp.read_barcodes(img) if r.text]
    except ImportError:
        pass
    import cv2  # fallback: fine for single or sparse symbols, weak on v40 sheets
    img = cv2.imread(path, cv2.IMREAD_GRAYSCALE)
    if img is None:
        print(f"  skip {path}: not an image", file=sys.stderr)
        return []
    det = cv2.QRCodeDetector()
    ok, texts, _, _ = det.detectAndDecodeMulti(img)
    found = [t for t in texts if t] if ok else []
    if not found:
        t, _, _ = det.detectAndDecode(img)
        found = [t] if t else []
    return found


def reassemble_frames(args, unseal: bool = True):
    """Collect, validate, and optionally unseal WFK1 frames from args.inputs."""
    frames = {}
    manifest = None
    kid_seen = set()
    want_kid = getattr(args, "kid", None)
    if want_kid:
        want_kid = want_kid.strip().upper()
    for path in args.inputs:
        texts = read_qr_texts(path)
        new = 0
        for t in texts:
            f = parse_frame(t)
            if not f:
                continue
            kid, idx, tot, payload = f
            if want_kid and kid != want_kid:
                continue
            kid_seen.add(kid)
            if idx == 0:
                manifest = json.loads(payload)
            elif idx not in frames:
                frames[idx] = (kid, tot, payload)
                new += 1
        print(f"  {path}: {new} new frames")
    if len(kid_seen) > 1:
        sys.exit(f"Mixed key-rolls in input: KIDs {sorted(kid_seen)} (pass --kid <KID> to select one)")
    if not frames:
        sys.exit("No valid WFK1 frames found")
    tot = next(iter(frames.values()))[1]
    missing = [i for i in range(1, tot + 1) if i not in frames]
    if missing:
        print(f"Missing {len(missing)} of {tot} frames: "
              + ", ".join(f"{m:04d}" for m in missing[:60])
              + (" ..." if len(missing) > 60 else ""), file=sys.stderr)
        sys.exit(2)
    raw = b"".join(frames[i][2] for i in range(1, tot + 1))
    roll_fp = fingerprint(raw)
    kid = next(iter(kid_seen))
    if roll_fp[:8] != kid:
        sys.exit(f"Reassembled key fingerprint {roll_fp[:8]} does not match KID {kid}")
    if manifest:
        if manifest["sha3_256"] != roll_fp or manifest["len"] != len(raw):
            sys.exit("Reassembled payload does not match the manifest")
    else:
        print("Warning: manifest frame 0000 not scanned; verified against KID only",
              file=sys.stderr)

    sealed = is_sealed_payload(raw) or bool(manifest and manifest.get("sealed"))
    if sealed and unseal:
        pw = resolve_passphrase(args, confirm=False)
        try:
            key_data = unseal_payload(raw, pw)
        except Exception as exc:
            sys.exit(f"Failed to unseal paper key-roll (wrong passphrase or tampered data): {exc}")
        raw_key_fp = fingerprint(key_data)
        if manifest:
            if manifest.get("key_sha3_256") and manifest["key_sha3_256"] != raw_key_fp:
                sys.exit("Unsealed key does not match manifest key_sha3_256")
            if manifest.get("key_len") and manifest["key_len"] != len(key_data):
                sys.exit("Unsealed key length does not match manifest key_len")
    else:
        key_data = raw

    if sealed and not unseal:
        canon_fp, fp_scope = roll_fp, "raw"
    else:
        canon_fp, fp_scope = canonical_fingerprint(key_data)
        if manifest and manifest.get("der_sha3_256") and manifest["der_sha3_256"] != canon_fp:
            sys.exit("Reassembled key/certificate DER SHA3-256 does not match manifest der_sha3_256")

    if getattr(args, "expect", None):
        expected = args.expect.replace(" ", "").upper()
        if expected != canon_fp:
            sys.exit(f"SHA3-256 ({fp_scope}) differs from --expect fingerprint")

    return key_data, canon_fp, fp_scope, roll_fp, manifest, sealed


def cmd_decode(args):
    data, fp, fp_scope, roll_fp, manifest, sealed = reassemble_frames(args, unseal=True)
    write_secret_file(args.output, data, mode=0o600)
    if args.write_checksum:
        chk_path = args.output + ".sha3_256"
        chk_line = f"{fp}  {os.path.basename(args.output)}\n".encode("ascii")
        write_secret_file(chk_path, chk_line, mode=0o600)
    label, _ = detect_key_type(data)
    if manifest and manifest.get("type"):
        label = manifest["type"]
    seal_note = " [unsealed]" if sealed else ""
    print(f"Wrote {args.output}: {len(data):,} bytes, {label}{seal_note} (mode 600)")
    if args.write_checksum:
        print(f"Wrote {args.output}.sha3_256 (mode 600)")
    scope_tag = f" ({fp_scope})" if fp_scope != "raw" else ""
    print(f"SHA3-256{scope_tag}:")
    for line in fp_groups(fp):
        print("  " + line)


def cmd_verify(args):
    data, fp, fp_scope, roll_fp, manifest, sealed = reassemble_frames(args, unseal=not args.no_unseal)
    if sealed and args.no_unseal:
        label = manifest.get("type", "sealed key-roll") if manifest else "sealed key-roll"
        print(f"Verified sealed roll (unseal skipped): {len(data):,} bytes, {label}")
        print("Roll SHA3-256:")
        for line in fp_groups(roll_fp):
            print("  " + line)
        return
    label, _ = detect_key_type(data)
    if manifest and manifest.get("type"):
        label = manifest["type"]
    seal_note = " [unsealed]" if sealed else ""
    print(f"Verified OK: {len(data):,} bytes, {label}{seal_note} (nothing written)")
    scope_tag = f" ({fp_scope})" if fp_scope != "raw" else ""
    print(f"SHA3-256{scope_tag}:")
    for line in fp_groups(fp):
        print("  " + line)


# ---------------------------------------------------------------- encode ---
def cmd_encode(args):
    with open(args.key, "rb") as fh:
        raw_data = fh.read()
    if not raw_data:
        sys.exit("Key file is empty")
    label, klass = detect_key_type(raw_data)
    if klass == "secret-key" and not args.allow_secret:
        sys.exit(f"{label}: private keys are guarded by default. "
                 "Pass --allow-secret (recommended with --seal) for paper QR relay.")
    if args.type:
        label = args.type

    want_seal = bool(args.seal or args.passphrase_file or args.passphrase_env)
    raw_key_fp = fingerprint(raw_data)
    canon_fp, fp_scope = canonical_fingerprint(raw_data)
    if want_seal:
        pw = resolve_passphrase(args, confirm=True)
        payload_data = seal_payload(raw_data, pw)
    else:
        payload_data = raw_data

    frames, manifest = build_frames(
        payload_data, label, klass, args.qr_version, args.ecc,
        sealed=want_seal, key_sha3_256=raw_key_fp, key_len=len(raw_data),
        der_sha3_256=canon_fp if fp_scope != "raw" else "",
        der_scope=fp_scope if fp_scope != "raw" else "",
    )
    pages = None
    if args.output:
        pages = write_pdf(args.output, frames, manifest, args.qr_version, args.ecc,
                          args.cols, args.rows, args.node)
    if args.frames_out:
        write_secret_file(args.frames_out, ("\n".join(frames) + "\n").encode("ascii"), mode=0o600)
    if args.png_dir:
        import segno
        os.makedirs(args.png_dir, exist_ok=True)
        for f in frames:
            idx = f.split(":")[2]
            segno.make(f, error=args.ecc, mode="alphanumeric", boost_error=False
                       ).save(os.path.join(args.png_dir, f"{manifest['sha3_256'][:8]}_{idx}.png"),
                              scale=4, border=4)
    print(f"Key       {label}, {len(raw_data):,} bytes")
    print(f"Relay     paper-qr ({'SEALED scrypt+AES-256-GCM' if want_seal else 'unencrypted'})")
    print(f"KID       {manifest['sha3_256'][:8]}")
    print(f"Frames    {manifest['frames']} data + 1 manifest, {manifest['chunk']} bytes each")
    print(f"QR        v{args.qr_version}-{args.ecc}, {args.cols}x{args.rows} per sheet")
    if pages is not None:
        print(f"Sheets    {pages} (A4) -> {args.output}")
    if args.frames_out:
        print(f"FramesOut {args.frames_out} (mode 600)")
    scope_tag = f" ({fp_scope})" if fp_scope != "raw" else ""
    print(f"Key SHA3-256{scope_tag}:" if want_seal else f"SHA3-256{scope_tag}:")
    for line in fp_groups(canon_fp):
        print("  " + line)
    if want_seal:
        print("Roll SHA3-256:")
        for line in fp_groups(manifest["sha3_256"]):
            print("  " + line)


def write_ceremony_pdf(path: str, record: dict, qr_items: list, ecc: str,
                       cols: int, rows: int, node: str) -> int:
    """Render numbered A4 ceremony sheets recording canonical DER SHA3-256 fingerprints
    for both cold roots and scannable WFK1 QR frames for dual artifact-signing public keys."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas

    W, H = A4
    margin = 12 * mm
    head = 16 * mm
    foot = 10 * mm
    cell_w = (W - 2 * margin) / cols
    cell_h = (H - 2 * margin - head - foot) / rows
    label_h = 7 * mm
    qsize = min(cell_w - 4 * mm, cell_h - label_h - 2 * mm)

    per_page = cols * rows
    qr_pages = -(-len(qr_items) // per_page) if qr_items else 0
    pages = 1 + qr_pages
    cid = record["ceremony_sha3_256"][:8]

    c = canvas.Canvas(path, pagesize=A4)
    c.setTitle(f"Wallfacer Dual-Family Ceremony {cid}")
    c.setAuthor("ThereminQ-PQC wallfacer_paper_keyroll.py")

    def header_footer(page_no: int, title: str):
        c.setFont("Helvetica-Bold", 11)
        c.drawString(margin, H - margin - 5 * mm, title)
        c.setFont("Helvetica", 8)
        c.drawString(margin, H - margin - 10 * mm,
                     "RESTRICTED : Dual-Family PQC Cold Roots & Artifact Public Keys (Rev 2 Ceremony)")
        c.drawRightString(W - margin, H - margin - 5 * mm, f"CEREMONY {cid}")
        c.drawRightString(W - margin, H - margin - 10 * mm, f"Sheet {page_no} / {pages}")
        c.setLineWidth(0.5)
        c.line(margin, H - margin - head + 2 * mm, W - margin, H - margin - head + 2 * mm)
        c.line(margin, margin + foot - 2 * mm, W - margin, margin + foot - 2 * mm)
        c.setFont("Courier", 7)
        c.drawString(margin, margin + 2 * mm,
                     "CEREMONY SHA3-256 " + record["ceremony_sha3_256"][:32] + " " + record["ceremony_sha3_256"][32:])
        c.drawRightString(W - margin, margin + 2 * mm, "WFK1 dual-family trust ceremony")

    header_footer(1, "WALLFACER DUAL-FAMILY PQC CEREMONY SHEET")
    y = H - margin - head - 6 * mm
    c.setFont("Helvetica-Bold", 10)
    c.drawString(margin, y, f"Node / Enclave: {node or '-'}    QR Provisioning Symbols: {len(qr_items)} across {qr_pages} sheet(s)")
    y -= 7 * mm

    sections = [
        ("Cold Root A — SLH-DSA-SHA2-256s (10y Hash-Only Anchor)", record["cold_root_a"]),
        ("Cold Root B — ML-DSA-87 (10y Chromium 156 Bridge Root)", record["cold_root_b"]),
        ("Artifact Public Key A — SLH-DSA-SHA2-256s (FIPS 205)", record["artifact_slh_pub"]),
        ("Artifact Public Key B — ML-DSA-87 (FIPS 204)", record["artifact_mldsa_pub"]),
    ]
    for heading, entry in sections:
        c.setFont("Helvetica-Bold", 9.5)
        kid_tag = f"  [QR KID {entry['kid']}]" if entry.get("kid") else ""
        c.drawString(margin, y, f"{heading}{kid_tag}")
        y -= 4.5 * mm
        c.setFont("Helvetica", 8.5)
        c.drawString(margin + 3 * mm, y,
                     f"File: {entry['filename']}  |  Verified: {entry['algorithm']} ({entry['sha3_256_scope']})  |  {entry['der_len']:,} DER bytes")
        y -= 5 * mm
        c.setFont("Courier-Bold", 10.5)
        for line in fp_groups(entry["sha3_256"]):
            c.drawString(margin + 3 * mm, y, line)
            y -= 5 * mm
        y -= 4 * mm

    c.setFont("Helvetica-Bold", 9.5)
    c.drawString(margin, y, "Enclave Provisioning & Verification (All fingerprints are canonical DER SHA3-256)")
    y -= 5 * mm
    c.setFont("Helvetica", 8.5)
    for step in (
        "1. Confirm both Cold Root X.509 DER SHA3-256 fingerprints against wf-ca / pqc-ca trust.",
        f"2. Decode SLH-DSA pubkey: wf-keyroll decode <pdf/scans> --kid {record['artifact_slh_pub']['kid']} -o artifact-slh.pub.pem --expect <SPKI-DER-SHA3>",
        f"3. Decode ML-DSA pubkey:  wf-keyroll decode <pdf/scans> --kid {record['artifact_mldsa_pub']['kid']} -o artifact-mldsa.pub.pem --expect <SPKI-DER-SHA3>",
        "4. Cross-check artifact SPKI DER SHA3-256 values directly against .wfsig2 manifests.",
    ):
        c.drawString(margin + 3 * mm, y, step)
        y -= 4.5 * mm
    c.showPage()

    for p in range(qr_pages):
        header_footer(p + 2, f"CEREMONY PUBLIC-KEY QR FRAMES  {p * per_page + 1:02d}"
                             f"..{min((p + 1) * per_page, len(qr_items)):02d} of {len(qr_items):02d}")
        for k in range(per_page):
            i = p * per_page + k
            if i >= len(qr_items):
                break
            tag, frame = qr_items[i]
            r, col = divmod(k, cols)
            cx = margin + col * cell_w + (cell_w - qsize) / 2
            cy = H - margin - head - (r + 1) * cell_h + label_h
            draw_qr(c, frame, cx, cy, qsize, None, ecc)
            parts = frame.split(":")
            c.setFont("Courier-Bold", 7.5)
            c.drawCentredString(cx + qsize / 2, cy - 3.5 * mm,
                                f"{tag} {parts[1]} {parts[2]}/{parts[3]}")
        c.showPage()

    c.save()
    return pages


def _openssl_supports_pqc() -> bool:
    """Return True if an OpenSSL >= 3.5 binary is available on PATH."""
    if not shutil.which("openssl"):
        return False
    env = {k: v for k, v in os.environ.items() if k not in ("OPENSSL_CONF", "OPENSSL_MODULES")}
    try:
        res = subprocess.run(
            ["openssl", "version"], env=env, capture_output=True, text=True, check=False, timeout=5
        )
    except Exception:
        return False
    if res.returncode != 0:
        return False
    parts = res.stdout.strip().split()
    if len(parts) < 2:
        return False
    ver = parts[1].split(".")
    try:
        major = int(ver[0])
        minor = int("".join(ch for ch in ver[1] if ch.isdigit()))
    except (IndexError, ValueError):
        return False
    return (major, minor) >= (3, 5)


def _verify_self_signed_root_openssl(path: str) -> tuple:
    """Cryptographically verify self-signature of a PQC root cert via OpenSSL 3.5+ (-check_ss_sig).
    Fails closed if OpenSSL >= 3.5 is missing or too old on PATH."""
    if not _openssl_supports_pqc():
        return False, "OpenSSL >= 3.5 is required on PATH to verify PQC root self-signatures"
    env = {k: v for k, v in os.environ.items() if k not in ("OPENSSL_CONF", "OPENSSL_MODULES")}
    res = subprocess.run(
        [
            "openssl", "verify", "-provider", "default",
            "-x509_strict", "-check_ss_sig",
            "-CAfile", path, path,
        ],
        env=env, capture_output=True, text=True, check=False, timeout=15,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip().splitlines()
        return False, detail[-1] if detail else f"openssl verify exit {res.returncode}"
    return True, ""


def validate_ceremony_input(path: str, role_name: str, expected_pem_label: str,
                            expected_alg: str) -> tuple:
    """Strictly validate PEM block type, ASN.1 DER structure, root-CA constraints, and exact
    PQC algorithm OID for a dual-family ceremony input. Returns (raw_bytes, der_bytes, label, scope)."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if not raw:
        sys.exit(f"REFUSED: {role_name} ({path}) is empty")
    lbl, klass = detect_key_type(raw)
    if klass == "secret-key":
        sys.exit(f"REFUSED: {role_name} ({path}) is a private key ({lbl}); ceremony sheets accept public keys/roots only")

    pem = extract_single_pem(raw)
    if pem is None:
        sys.exit(f"REFUSED: {role_name} ({path}) must contain a single valid PEM {expected_pem_label} block")
    pem_label, der = pem
    if pem_label != expected_pem_label:
        sys.exit(
            f"REFUSED: {role_name} ({path}) has PEM type '{pem_label}', expected '{expected_pem_label}'"
        )

    if expected_pem_label == "CERTIFICATE":
        try:
            info = parse_x509_info(der)
        except ValueError as exc:
            sys.exit(f"REFUSED: {role_name} ({path}) has invalid X.509 DER: {exc}")
        subj_alg, sig_alg = info["subject_alg"], info["sig_alg"]
        if subj_alg != expected_alg or sig_alg != expected_alg:
            sys.exit(
                f"REFUSED: {role_name} ({path}) algorithm mismatch "
                f"(got key='{subj_alg or 'unknown'}', sig='{sig_alg or 'unknown'}', "
                f"expected self-signed '{expected_alg}')"
            )
        if not info["is_self_issued"]:
            sys.exit(
                f"REFUSED: {role_name} ({path}) is not self-issued (issuer != subject); "
                f"intermediate or leaf certificates cannot be recorded as cold roots"
            )
        if not info["is_ca"]:
            sys.exit(
                f"REFUSED: {role_name} ({path}) lacks basicConstraints CA:TRUE; "
                f"end-entity certificates cannot be recorded as cold roots"
            )
        if info["has_key_usage"] and not info["key_cert_sign"]:
            sys.exit(
                f"REFUSED: {role_name} ({path}) keyUsage lacks keyCertSign; "
                f"not a valid CA root certificate"
            )
        if info["aki"] is not None and info["ski"] is not None and info["aki"] != info["ski"]:
            sys.exit(
                f"REFUSED: {role_name} ({path}) authorityKeyIdentifier does not match "
                f"subjectKeyIdentifier; intermediate certificates cannot be recorded as cold roots"
            )
        if not _openssl_supports_pqc():
            sys.exit(
                f"REFUSED: {role_name} ({path}) cannot verify cryptographic self-signature: "
                f"OpenSSL >= 3.5 is required on PATH"
            )
        sig_ok, sig_err = _verify_self_signed_root_openssl(path)
        if not sig_ok:
            sys.exit(
                f"REFUSED: {role_name} ({path}) failed cryptographic self-signature check "
                f"(not a self-signed root): {sig_err}"
            )
        scope = "X.509 DER"
    elif expected_pem_label == "PUBLIC KEY":
        try:
            spki_alg = parse_spki_algorithm(der)
        except ValueError as exc:
            sys.exit(f"REFUSED: {role_name} ({path}) has invalid SPKI DER: {exc}")
        if spki_alg != expected_alg:
            sys.exit(
                f"REFUSED: {role_name} ({path}) algorithm mismatch "
                f"(got '{spki_alg or 'unknown'}', expected '{expected_alg}')"
            )
        scope = "SPKI DER"
    else:
        sys.exit(f"REFUSED: unsupported ceremony PEM type '{expected_pem_label}'")

    return raw, der, lbl, scope


def cmd_ceremony(args):
    """Verify exact algorithms and record canonical DER SHA3-256 fingerprints for both
    10-year cold roots plus scannable WFK1 QR frames for dual artifact public keys."""
    def load_verified_item(path: str, role_name: str, expected_pem_label: str,
                           expected_alg: str, encode_qr: bool):
        raw, der, lbl, scope = validate_ceremony_input(
            path, role_name, expected_pem_label, expected_alg
        )
        der_fp = fingerprint(der)
        entry = {
            "filename": os.path.basename(path),
            "type": lbl,
            "algorithm": expected_alg,
            "sha3_256_scope": scope,
            "len": len(raw),
            "der_len": len(der),
            "sha3_256": der_fp,
        }
        frames = []
        if encode_qr:
            frames, man = build_frames(
                raw, lbl, "public", args.qr_version, args.ecc,
                der_sha3_256=der_fp, der_scope=scope,
            )
            entry["kid"] = man["sha3_256"][:8]
            entry["frames"] = man["frames"] + 1
        return entry, frames

    root_a, root_a_frames = load_verified_item(
        args.slh_root, "Cold Root A (SLH-DSA)", "CERTIFICATE", "SLH-DSA-SHA2-256s", args.include_root_qrs
    )
    root_b, root_b_frames = load_verified_item(
        args.mldsa_root, "Cold Root B (ML-DSA)", "CERTIFICATE", "ML-DSA-87", args.include_root_qrs
    )
    pub_slh, slh_frames = load_verified_item(
        args.slh_pub, "Artifact SLH-DSA public key", "PUBLIC KEY", "SLH-DSA-SHA2-256s", True
    )
    pub_mld, mld_frames = load_verified_item(
        args.mldsa_pub, "Artifact ML-DSA public key", "PUBLIC KEY", "ML-DSA-87", True
    )

    qr_items = []
    if args.include_root_qrs:
        qr_items += [("ROOT-SLH", f) for f in root_a_frames]
        qr_items += [("ROOT-MLD", f) for f in root_b_frames]
    qr_items += [("ART-SLH", f) for f in slh_frames]
    qr_items += [("ART-MLD", f) for f in mld_frames]

    record = {
        "format": "wf-ceremony-v2",
        "node": args.node or "",
        "cold_root_a": root_a,
        "cold_root_b": root_b,
        "artifact_slh_pub": pub_slh,
        "artifact_mldsa_pub": pub_mld,
    }
    canon = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    record["ceremony_sha3_256"] = fingerprint(canon)

    pages = None
    if args.output:
        pages = write_ceremony_pdf(args.output, record, qr_items, args.ecc,
                                   args.cols, args.rows, args.node)
    if args.frames_out:
        all_frames = [f for _, f in qr_items]
        write_secret_file(args.frames_out, ("\n".join(all_frames) + "\n").encode("ascii"), mode=0o600)
    if args.log:
        write_secret_file(args.log, (json.dumps(record, indent=2) + "\n").encode("utf-8"), mode=0o600)

    print(f"Ceremony  {record['ceremony_sha3_256'][:8]}")
    print(f"Root A    {root_a['algorithm']} (X.509 DER)  SHA3-256 {root_a['sha3_256']}")
    print(f"Root B    {root_b['algorithm']} (X.509 DER)  SHA3-256 {root_b['sha3_256']}")
    print(f"Art SLH   KID {pub_slh['kid']} (SPKI DER)   SHA3-256 {pub_slh['sha3_256']}")
    print(f"Art MLDSA KID {pub_mld['kid']} (SPKI DER)   SHA3-256 {pub_mld['sha3_256']}")
    if pages is not None:
        print(f"Sheets    {pages} (A4) -> {args.output}")
    if args.log:
        print(f"AuditLog  {args.log}")


def cmd_psk(args):
    data = secrets.token_bytes(args.bytes)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    print(f"Wrote {args.output}: {args.bytes} random bytes (mode 600)")
    print("SHA3-256:")
    for line in fp_groups(fingerprint(data)):
        print("  " + line)


def _add_passphrase_args(parser):
    parser.add_argument("--passphrase-file", help="read seal passphrase from file (first line)")
    parser.add_argument("--passphrase-env", help="read seal passphrase from environment variable")


def main():
    ap = argparse.ArgumentParser(
        description="Wallfacer out-of-band paper QR key-roll (alternative to radio/IP relay)"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("encode", help="key file -> printable QR key-roll PDF")
    e.add_argument("key", help="key file (e.g. Rosenpass pqpk/pqsk, PKI ML-DSA/ML-KEM .key, PSK)")
    e.add_argument("-o", "--output", default="keyroll.pdf",
                   help="output PDF path (default keyroll.pdf; pass '' to skip PDF with --frames-out)")
    e.add_argument("--qr-version", type=int, default=40, choices=range(10, 41),
                   metavar="10..40", help="symbol version for full frames (default 40)")
    e.add_argument("--ecc", default="M", choices="LMQH")
    e.add_argument("--cols", type=int, default=3)
    e.add_argument("--rows", type=int, default=4)
    e.add_argument("--node", default="", help="node / owner name printed on the cover")
    e.add_argument("--type", help="override the detected key type label")
    e.add_argument("--png-dir", help="also write one PNG per frame here")
    e.add_argument("--frames-out", help="also write raw WFK1 frames (one per line, mode 600)")
    e.add_argument("--allow-secret", action="store_true",
                   help="permit encoding a detected PQC private key for paper QR relay")
    e.add_argument("--seal", action="store_true",
                   help="passphrase-encrypt payload (scrypt + AES-256-GCM) for paper transport")
    _add_passphrase_args(e)
    e.set_defaults(func=cmd_encode)

    d = sub.add_parser("decode", help="scans / PDF / text dumps -> key file")
    d.add_argument("inputs", nargs="+", help="PNG/JPG scans, PDF, or .txt (one frame per line)")
    d.add_argument("-o", "--output", required=True)
    d.add_argument("--kid", help="select a specific 8-hex KID from multi-key ceremony sheets")
    d.add_argument("--expect", help="canonical SHA3-256 (DER for cert/pubkey, raw for binary keys), hex")
    d.add_argument("--write-checksum", action="store_true",
                   help="also write <output>.sha3_256 (mode 600) for gateway startup verification")
    _add_passphrase_args(d)
    d.set_defaults(func=cmd_decode)

    v = sub.add_parser("verify", help="verify scans / PDF / text dumps without writing key")
    v.add_argument("inputs", nargs="+", help="PNG/JPG scans, PDF, or .txt (one frame per line)")
    v.add_argument("--kid", help="select a specific 8-hex KID from multi-key ceremony sheets")
    v.add_argument("--expect", help="canonical SHA3-256 (DER for cert/pubkey, raw for binary keys), hex")
    v.add_argument("--no-unseal", action="store_true",
                   help="check WFK1 framing and roll SHA3-256 without prompting for passphrase")
    _add_passphrase_args(v)
    v.set_defaults(func=cmd_verify)

    c = sub.add_parser("ceremony",
                       help="verify algorithms, record canonical DER SHA3-256 cold root fingerprints & provision dual artifact public keys on A4 QR sheets")
    c.add_argument("--slh-root", required=True, help="Cold Root A (SLH-DSA-SHA2-256s) root certificate PEM")
    c.add_argument("--mldsa-root", required=True, help="Cold Root B (ML-DSA-87) root certificate PEM")
    c.add_argument("--slh-pub", required=True, help="SLH-DSA-SHA2-256s artifact public key PEM")
    c.add_argument("--mldsa-pub", required=True, help="ML-DSA-87 artifact public key PEM")
    c.add_argument("-o", "--output", default="ceremony-keyroll.pdf",
                   help="output A4 ceremony PDF (pass '' to skip PDF)")
    c.add_argument("--log", help="optional JSON ceremony fingerprint audit log path")
    c.add_argument("--frames-out", help="optional raw WFK1 frame dump path")
    c.add_argument("--include-root-qrs", action="store_true",
                   help="also include full root certificate PEM QR frames on data sheets")
    c.add_argument("--qr-version", type=int, default=40, choices=range(10, 41), metavar="10..40")
    c.add_argument("--ecc", default="M", choices="LMQH")
    c.add_argument("--cols", type=int, default=3)
    c.add_argument("--rows", type=int, default=4)
    c.add_argument("--node", default="", help="enclave / ceremony identifier")
    c.set_defaults(func=cmd_ceremony)

    p = sub.add_parser("psk", help="generate a random pre-shared key file")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--bytes", type=int, default=32)
    p.set_defaults(func=cmd_psk)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
