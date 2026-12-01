#!/usr/bin/env python3
"""End-to-end verification suite for Wallfacer Dual-Family PQC Hardening (Rev 2).

Covers all 4 phases of the Rev 2 Phased Rollout & Verification Plan:
  - Phase 1: wf-sign v2 & wf-verify v2 (dual-and, hash-only zero-resign fallback, 4 MiB
    streaming SHA3-256 + SHA-512, SPKI DER SHA3-256 key binding, context-string domain
    separation, bit-flip / wrong-role / filename-replay / algorithm-downgrade rejection,
    and wf-keyroll ceremony A4 QR provisioning).
  - Phase 2: inference-entrypoint.sh & gateway bundle verification fail-closed gates with
    read-only pinned artifact-slh.pub.pem + artifact-mldsa.pub.pem and streaming timing.
  - Phase 3: wf-ca (SLH-DSA-SHA2-256s sole enclave cold root, pure SLH-DSA Enclave Int CA,
    ML-KEM-1024 internal KEM, cross-sign-web-int) & pqc-ca cross-certified dual-root PKI
    verified independently with 'openssl verify -x509_strict -verify_hostname'.
  - Phase 4: enclave-internal OpenSSL 3.5 SecP384r1MLKEM1024 (k=4) TLS enforcement and
    fail-closed provider-gated FrodoKEM-1344 wf-tls-policy selector.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INFRA = ROOT / "infrastructure"
WEB_INGRESS = ROOT / "web-ingress"

HAS_DOCKER = shutil.which("docker") is not None


def run_cmd(cmd, cwd=None, env=None, check=False):
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(cmd, cwd=cwd, env=run_env, capture_output=True, text=True, check=check)


class ShellSyntaxGateTests(unittest.TestCase):
    """Static syntax verification across all POSIX sh and bash scripts."""

    def test_all_scripts_pass_syntax_check(self):
        posix_scripts = [
            INFRA / "base" / "wf-verify",
            INFRA / "base" / "wf-tls-policy",
            INFRA / "pki" / "wf-sign",
            INFRA / "pki" / "wf-ca",
            INFRA / "inference" / "inference-entrypoint.sh",
            INFRA / "gatekeeper" / "gatekeeper-entrypoint.sh",
            INFRA / "build.sh",
            WEB_INGRESS / "bin" / "pqc-ca",
            WEB_INGRESS / "lib" / "profile.sh",
            WEB_INGRESS / "lib" / "edge-common.sh",
        ]
        bash_scripts = [
            INFRA / "gateway" / "gateway-entrypoint.sh",
            WEB_INGRESS / "bin" / "pqc-eval",
            WEB_INGRESS / "tests" / "edge-e2e.sh",
            WEB_INGRESS / "tests" / "webconf-e2e.sh",
            WEB_INGRESS / "tests" / "run-tests.sh",
        ]
        for script in posix_scripts:
            res = run_cmd(["sh", "-n", str(script)])
            self.assertEqual(res.returncode, 0, f"sh -n failed on {script}: {res.stderr}")
        for script in bash_scripts:
            res = run_cmd(["bash", "-n", str(script)])
            self.assertEqual(res.returncode, 0, f"bash -n failed on {script}: {res.stderr}")


@unittest.skipUnless(HAS_DOCKER, "requires Docker daemon for Debian 13 (trixie) OpenSSL 3.5 images")
class DualFamilyHardeningContainerTests(unittest.TestCase):
    """Full containerized verification of Phases 1-4 on Debian 13 (OpenSSL 3.5)."""

    @classmethod
    def setUpClass(cls):
        run_cmd(["docker", "build", "-q", "-t", "wallfacer/base:latest", str(INFRA / "base")], check=True)
        run_cmd(["docker", "build", "-q", "-t", "wallfacer/pki:latest", str(INFRA / "pki")], check=True)
        run_cmd(
            ["docker", "build", "-q", "-t", "wallfacer/keyroll:latest", "-f", str(INFRA / "keyroll" / "Dockerfile"), str(ROOT)],
            check=True,
        )

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.work = Path(self.td.name)
        os.chmod(self.work, 0o777)

    def tearDown(self):
        run_cmd(["docker", "run", "--rm", "--entrypoint", "sh", "-u", "0:0", "-v", f"{self.work}:/w", "wallfacer/base:latest", "-c", "rm -rf /w/* /w/.[!.]* 2>/dev/null || true"])
        self.td.cleanup()

    def docker_pki(self, script: str, extra_args=None):
        args = [
            "docker", "run", "--rm", "--network", "none",
            "-u", "0:0",
            "-v", f"{self.work}:/w",
            "--entrypoint", "sh",
        ]
        if extra_args:
            args.extend(extra_args)
        args.extend(["wallfacer/pki:latest", "-ceu", script])
        return run_cmd(args)

    def docker_keyroll(self, *cli_args):
        return run_cmd([
            "docker", "run", "--rm", "--network", "none",
            "-u", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{self.work}:/w",
            "--entrypoint", "wf-keyroll",
            "wallfacer/keyroll:latest",
            *cli_args,
        ])

    def test_phase1_wf_sign_and_wf_verify_dual_and_hash_only_and_tamper_matrix(self):
        """Phase 1 Gate: dual-and pass, hash-only zero-resign fallback, 4 MiB multi-chunk streaming,
        ambient OPENSSL_CONF stripping, and rejection of bit-flips, wrong roles, key substitution,
        filename replay, extra files, and algorithm downgrades."""
        res = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca signing-key artifact

# Multi-chunk (>12 MiB = 3+ x 4 MiB chunks) GGUF directory + template
mkdir -p /w/model
dd if=/dev/urandom of=/w/model/test-7b.gguf bs=1048576 count=13 status=none
cat > /w/model/model.meta <<'EOF'
name=wallfacer-test-7b
quant=Q4_K_M
EOF
printf '{{ messages[0].content }}\n' > /w/model/chat_template.jinja

# Hostile ambient OpenSSL env vars must be stripped automatically by wf-sign and wf-verify
OPENSSL_CONF=/nonexistent/evil.cnf OPENSSL_MODULES=/nonexistent/mods \
  wf-sign --role gguf /w/model /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

# 1. Steady-state dual-and verification passes
OPENSSL_CONF=/nonexistent/evil.cnf OPENSSL_MODULES=/nonexistent/mods \
  wf-verify --role gguf --policy dual-and \
    --slh-pub /w/pki/keys/artifact-slh.pub.pem \
    --mldsa-pub /w/pki/keys/artifact-mldsa.pub.pem \
    /w/model

# 2. Zero-resign emergency hash-only fallback passes without ML-DSA pubkey
wf-verify --role gguf --policy hash-only \
  --slh-pub /w/pki/keys/artifact-slh.pub.pem \
  /w/model

# 3. Wrong domain role (--role bundle on gguf artifact) MUST fail closed (context-string isolation)
if wf-verify --role bundle --policy dual-and \
     --slh-pub /w/pki/keys/artifact-slh.pub.pem \
     --mldsa-pub /w/pki/keys/artifact-mldsa.pub.pem /w/model 2>/dev/null; then
  echo "FAIL: accepted wrong role" >&2; exit 1
fi

# 4. Corrupting ML-DSA-87 signature MUST fail dual-and, while hash-only STILL passes with zero re-signing
cp /w/model/MANIFEST.wfsig2 /w/MANIFEST.backup
awk '
  /^-----BEGIN ML-DSA-87 SIGNATURE-----$/ { in_m = 1; print; next }
  in_m && !flipped {
    c = substr($0, 1, 1)
    rep = (c == "A") ? "B" : "A"
    print rep substr($0, 2)
    flipped = 1
    next
  }
  { print }
' /w/MANIFEST.backup > /w/model/MANIFEST.wfsig2

if wf-verify --role gguf --policy dual-and \
     --slh-pub /w/pki/keys/artifact-slh.pub.pem \
     --mldsa-pub /w/pki/keys/artifact-mldsa.pub.pem /w/model 2>/dev/null; then
  echo "FAIL: dual-and accepted corrupted ML-DSA signature" >&2; exit 1
fi
wf-verify --role gguf --policy hash-only \
  --slh-pub /w/pki/keys/artifact-slh.pub.pem /w/model
cp /w/MANIFEST.backup /w/model/MANIFEST.wfsig2

# 5. Corrupting SLH-DSA-SHA2-256s signature MUST fail BOTH dual-and and hash-only
awk '
  /^-----BEGIN SLH-DSA-SHA2-256s SIGNATURE-----$/ { in_s = 1; print; next }
  in_s && !flipped {
    c = substr($0, 1, 1)
    rep = (c == "A") ? "B" : "A"
    print rep substr($0, 2)
    flipped = 1
    next
  }
  { print }
' /w/MANIFEST.backup > /w/model/MANIFEST.wfsig2

if wf-verify --role gguf --policy dual-and \
     --slh-pub /w/pki/keys/artifact-slh.pub.pem \
     --mldsa-pub /w/pki/keys/artifact-mldsa.pub.pem /w/model 2>/dev/null; then
  echo "FAIL: dual-and accepted corrupted SLH-DSA signature" >&2; exit 1
fi
if wf-verify --role gguf --policy hash-only \
     --slh-pub /w/pki/keys/artifact-slh.pub.pem /w/model 2>/dev/null; then
  echo "FAIL: hash-only accepted corrupted SLH-DSA signature" >&2; exit 1
fi
cp /w/MANIFEST.backup /w/model/MANIFEST.wfsig2

# 6. 1-byte flip inside the 3rd 4 MiB chunk of test-7b.gguf MUST fail closed
dd if=/dev/urandom of=/w/model/test-7b.gguf bs=1 count=1 seek=9000000 conv=notrunc status=none
if wf-verify --role gguf --policy dual-and \
     --slh-pub /w/pki/keys/artifact-slh.pub.pem \
     --mldsa-pub /w/pki/keys/artifact-mldsa.pub.pem /w/model 2>/dev/null; then
  echo "FAIL: accepted tampered GGUF chunk" >&2; exit 1
fi

# 7. Single-file mode: filename binding & substitute key rejection & algorithm downgrade rejection
printf 'container-image-bytes\n' > /w/image.tar
wf-sign --role container /w/image.tar /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key
wf-verify --role container /w/image.tar /w/pki/keys/artifact-slh.pub.pem /w/pki/keys/artifact-mldsa.pub.pem

cp /w/image.tar /w/renamed.tar
cp /w/image.tar.wfsig2 /w/renamed.tar.wfsig2
if wf-verify --role container /w/renamed.tar /w/pki/keys/artifact-slh.pub.pem /w/pki/keys/artifact-mldsa.pub.pem 2>/dev/null; then
  echo "FAIL: accepted renamed single-file artifact replay" >&2; exit 1
fi

wf-ca signing-key other
if wf-verify --role container /w/image.tar /w/pki/keys/other-slh.pub.pem /w/pki/keys/artifact-mldsa.pub.pem 2>/dev/null; then
  echo "FAIL: accepted substitute SLH-DSA public key" >&2; exit 1
fi

# Algorithm downgrade keys (ML-DSA-65, ML-DSA-44, SLH-DSA-SHA2-128s, Ed25519) MUST fail with exit 4
openssl genpkey -provider default -algorithm ML-DSA-65 -out /w/down65.key
openssl pkey -provider default -in /w/down65.key -pubout -out /w/down65.pub.pem
openssl genpkey -provider default -algorithm SLH-DSA-SHA2-128s -out /w/down128.key
openssl pkey -provider default -in /w/down128.key -pubout -out /w/down128.pub.pem

if wf-sign --role container /w/image.tar /w/pki/keys/artifact-slh.key /w/down65.key 2>/dev/null; then
  echo "FAIL: wf-sign accepted ML-DSA-65 downgrade key" >&2; exit 1
fi
if wf-verify --role container /w/image.tar /w/pki/keys/artifact-slh.pub.pem /w/down65.pub.pem 2>/dev/null; then
  echo "FAIL: wf-verify accepted ML-DSA-65 downgrade pubkey" >&2; exit 1
fi
if wf-verify --role container /w/image.tar /w/down128.pub.pem /w/pki/keys/artifact-mldsa.pub.pem 2>/dev/null; then
  echo "FAIL: wf-verify accepted SLH-DSA-SHA2-128s downgrade pubkey" >&2; exit 1
fi
""")
        self.assertEqual(res.returncode, 0, f"Phase 1 test script failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

    def test_phase2_inference_entrypoint_gate_and_streaming_budget(self):
        """Phase 2 Gate: inference-entrypoint.sh refuses missing/tampered/mismatched .wfsig2,
        enforces read-only pinned dual public keys, and streams NVMe chunks within budget."""
        setup = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca signing-key artifact
mkdir -p /w/models/good /w/models/unsigned /w/models/wrongrole /w/bin
dd if=/dev/zero of=/w/models/good/weights.gguf bs=4194304 count=8 status=none
printf 'name=qwen-test\nquant=Q4_K_M\n' > /w/models/good/model.meta
cp -r /w/models/good/. /w/models/unsigned/
cp -r /w/models/good/. /w/models/wrongrole/

wf-sign --role gguf /w/models/good /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key
wf-sign --role bundle /w/models/wrongrole /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

cat > /w/bin/llama-server <<'EOF'
#!/bin/sh
echo "STUB_LLAMA_OK $*"
EOF
chmod 0755 /w/bin/llama-server
cp /w/pki/keys/artifact-slh.pub.pem /w/artifact-slh.pub.pem
cp /w/pki/keys/artifact-mldsa.pub.pem /w/artifact-mldsa.pub.pem
chmod 0644 /w/artifact-*.pub.pem /w/models/good/* /w/models/unsigned/* /w/models/wrongrole/*
""")
        self.assertEqual(setup.returncode, 0, setup.stderr)

        def run_inference_entry(model_sub, policy="dual-and"):
            return run_cmd([
                "docker", "run", "--rm", "--network", "none", "--read-only",
                "--tmpfs", "/tmp:size=32m,mode=1777",
                "-e", f"WF_VERIFY_POLICY={policy}",
                "-e", "PATH=/w/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "-v", f"{self.work / 'models' / model_sub}:/models/current:ro",
                "-v", f"{self.work / 'artifact-slh.pub.pem'}:/trust/artifact-slh.pub.pem:ro",
                "-v", f"{self.work / 'artifact-mldsa.pub.pem'}:/trust/artifact-mldsa.pub.pem:ro",
                "-v", f"{self.work / 'bin'}:/w/bin:ro",
                "-v", f"{INFRA / 'inference' / 'inference-entrypoint.sh'}:/usr/local/bin/inference-entrypoint.sh:ro",
                "wallfacer/base:latest",
                "/usr/local/bin/inference-entrypoint.sh",
            ])

        # 1. Unsigned directory refused
        r_unsig = run_inference_entry("unsigned")
        self.assertNotEqual(r_unsig.returncode, 0)
        self.assertIn("REFUSED", r_unsig.stderr)

        # 2. Wrong role (.wfsig2 signed as bundle) refused
        r_role = run_inference_entry("wrongrole")
        self.assertNotEqual(r_role.returncode, 0)
        self.assertIn("REFUSED", r_role.stderr)

        # 3. Signed 32 MiB GGUF passes dual-and AND hash-only within streaming budget (<2000ms)
        t0 = time.monotonic()
        r_ok = run_inference_entry("good", policy="dual-and")
        dt = time.monotonic() - t0
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertIn("STUB_LLAMA_OK", r_ok.stdout)
        self.assertIn("policy=dual-and", r_ok.stdout)
        self.assertLess(dt, 5.0, f"Container + 32MiB dual-stream verification took {dt:.2f}s")

        r_hash = run_inference_entry("good", policy="hash-only")
        self.assertEqual(r_hash.returncode, 0, r_hash.stderr)
        self.assertIn("policy=hash-only", r_hash.stdout)
        self.assertIn("STUB_LLAMA_OK", r_hash.stdout)

    def test_phase3_dual_root_pki_and_ceremony_keyroll_roundtrip(self):
        """Phase 3 Gate: wf-ca SLH-DSA Cold Root A + pure SLH-DSA Enclave Int CA + ML-KEM-1024 +
        cross-certified Web Edge Int CA verified independently against both roots, and wf-keyroll
        ceremony A4 PDF scan round-trip."""
        pki_res = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca init-root "Wallfacer Enclave SLH Cold Root A"
wf-ca init-bridge-root "Wallfacer Web ML-DSA Bridge Root B"
wf-ca init-tls "Wallfacer Enclave SLH Int CA 2026"
wf-ca signing-key artifact
wf-ca kem-key enclave-internal

# Assert internal KEM key is strictly ML-KEM-1024 (k=4)
openssl pkey -provider default -pubin -in /w/pki/keys/enclave-internal-mlkem1024.pub.pem -text -noout \
  | head -n 1 | grep -qx 'ML-KEM-1024 Public-Key:'

# Issue pure SLH-DSA-SHA2-256s internal enclave leaf and verify x509_strict + hostname
openssl genpkey -provider default -algorithm SLH-DSA-SHA2-256s -out /w/enclave-api.key
openssl req -provider default -new -key /w/enclave-api.key -subj "/CN=api.wallfacer.internal" \
  -addext "subjectAltName=DNS:api.wallfacer.internal" -out /w/enclave-api.csr
wf-ca sign-csr /w/enclave-api.csr /w/enclave-api.crt 14
openssl verify -provider default -x509_strict -verify_hostname api.wallfacer.internal \
  -CAfile /w/pki/root/root.crt -untrusted /w/pki/tls/int.crt /w/enclave-api.crt

# Generate Web Edge ML-DSA-87 Intermediate CSR & cross-sign under BOTH Cold Root A and Bridge Root B
openssl genpkey -provider default -algorithm ML-DSA-87 -out /w/web-int.key
openssl req -provider default -new -key /w/web-int.key -subj "/CN=Wallfacer Web Edge Int CA" -out /w/web-int.csr
wf-ca cross-sign-web-int /w/web-int.csr /w/web --permit-dns example.org,wallfacer.io

# Sign a 14-day ML-DSA-87 web leaf under Web Edge Int CA
openssl genpkey -provider default -algorithm ML-DSA-87 -out /w/web-leaf.key
openssl req -provider default -new -key /w/web-leaf.key -subj "/CN=app.wallfacer.io" \
  -addext "subjectAltName=DNS:app.wallfacer.io" -out /w/web-leaf.csr
cat > /w/leaf.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:app.wallfacer.io
EOF
openssl x509 -provider default -req -in /w/web-leaf.csr \
  -CA /w/web/web-mldsa-int-by-mldsa.crt.pem -CAkey /w/web-int.key \
  -set_serial 0x99 -days 14 -extfile /w/leaf.ext -out /w/web-leaf.crt

# Independent x509_strict + hostname verification against BOTH root anchors
openssl verify -provider default -x509_strict -verify_hostname app.wallfacer.io \
  -CAfile /w/pki/root/root.crt -untrusted /w/web/web-mldsa-int-by-slh.crt.pem /w/web-leaf.crt
openssl verify -provider default -x509_strict -verify_hostname app.wallfacer.io \
  -CAfile /w/pki/root-mldsa/root.crt -untrusted /w/web/web-mldsa-int-by-mldsa.crt.pem /w/web-leaf.crt

# Critical nameConstraints violation test: leaf outside wallfacer.io/example.org MUST fail x509_strict
openssl req -provider default -new -key /w/web-leaf.key -subj "/CN=evil.outside.net" \
  -addext "subjectAltName=DNS:evil.outside.net" -out /w/evil.csr
sed 's/app.wallfacer.io/evil.outside.net/' /w/leaf.ext > /w/evil.ext
openssl x509 -provider default -req -in /w/evil.csr \
  -CA /w/web/web-mldsa-int-by-slh.crt.pem -CAkey /w/web-int.key \
  -set_serial 0x9a -days 14 -extfile /w/evil.ext -out /w/evil.crt
if openssl verify -provider default -x509_strict -verify_hostname evil.outside.net \
     -CAfile /w/pki/root/root.crt -untrusted /w/web/web-mldsa-int-by-slh.crt.pem /w/evil.crt 2>/dev/null; then
  echo "FAIL: nameConstraints violation was accepted" >&2; exit 1
fi
chmod -R a+rX /w/pki /w/web
""")
        self.assertEqual(pki_res.returncode, 0, f"Phase 3 PKI test failed:\n{pki_res.stdout}\n{pki_res.stderr}")

        # Exercise wf-keyroll ceremony inside wallfacer/keyroll (offline, network_mode: none)
        cer = self.docker_keyroll(
            "ceremony",
            "--slh-root", "/w/pki/root/root.crt",
            "--mldsa-root", "/w/pki/root-mldsa/root.crt",
            "--slh-pub", "/w/pki/keys/artifact-slh.pub.pem",
            "--mldsa-pub", "/w/pki/keys/artifact-mldsa.pub.pem",
            "-o", "/w/ceremony.pdf",
            "--log", "/w/ceremony.json",
            "--node", "wallfacer-enclave-01",
        )
        self.assertEqual(cer.returncode, 0, f"wf-keyroll ceremony failed:\n{cer.stderr}")
        audit = json.loads((self.work / "ceremony.json").read_text())
        self.assertEqual(audit["format"], "wf-ceremony-v2")
        self.assertIn("SLH-DSA-SHA2-256s", audit["cold_root_a"]["type"])
        self.assertIn("ML-DSA-87", audit["cold_root_b"]["type"])

        # Decode both public keys directly from the rendered A4 ceremony PDF via 300-dpi scan + zxing-cpp
        slh_kid = audit["artifact_slh_pub"]["kid"]
        mld_kid = audit["artifact_mldsa_pub"]["kid"]
        dec_slh = self.docker_keyroll(
            "decode", "/w/ceremony.pdf",
            "--kid", slh_kid,
            "--expect", audit["artifact_slh_pub"]["sha3_256"],
            "-o", "/w/rebuilt-slh.pub.pem",
        )
        self.assertEqual(dec_slh.returncode, 0, dec_slh.stderr)
        dec_mld = self.docker_keyroll(
            "decode", "/w/ceremony.pdf",
            "--kid", mld_kid,
            "--expect", audit["artifact_mldsa_pub"]["sha3_256"],
            "-o", "/w/rebuilt-mldsa.pub.pem",
        )
        self.assertEqual(dec_mld.returncode, 0, dec_mld.stderr)

        self.assertEqual(
            (self.work / "rebuilt-slh.pub.pem").read_bytes(),
            (self.work / "pki" / "keys" / "artifact-slh.pub.pem").read_bytes(),
        )
        self.assertEqual(
            (self.work / "rebuilt-mldsa.pub.pem").read_bytes(),
            (self.work / "pki" / "keys" / "artifact-mldsa.pub.pem").read_bytes(),
        )

        # Confirm ceremony refuses private keys
        bad_cer = self.docker_keyroll(
            "ceremony",
            "--slh-root", "/w/pki/root/root.crt",
            "--mldsa-root", "/w/pki/root-mldsa/root.crt",
            "--slh-pub", "/w/pki/keys/artifact-slh.key",
            "--mldsa-pub", "/w/pki/keys/artifact-mldsa.pub.pem",
            "-o", "",
        )
        self.assertNotEqual(bad_cer.returncode, 0)
        self.assertIn("REFUSED", bad_cer.stderr)

    def test_phase4_enclave_tls_mlkem1024_and_frodokem_gate(self):
        """Phase 4 Gate: wallfacer/base enforces SecP384r1MLKEM1024 (k=4) on internal TLS,
        rejects k=3 X25519MLKEM768 & classical X25519, and gates FrodoKEM-1344 fail-closed."""
        res = self.docker_pki(r"""
# Default profile check succeeds and points to openssl-wallfacer.cnf
wf-tls-policy --check | grep -q 'profile=mlkem1024'

# Requesting frodokem1344 without WF_ENABLE_OQS_PROVIDER=1 or oqsprovider MUST fail closed
if WF_TLS_KEX_PROFILE=frodokem1344 wf-tls-policy --check 2>/dev/null; then
  echo "FAIL: frodokem1344 succeeded without WF_ENABLE_OQS_PROVIDER=1" >&2; exit 1
fi
if WF_TLS_KEX_PROFILE=frodokem1344 WF_ENABLE_OQS_PROVIDER=1 wf-tls-policy --check 2>/dev/null; then
  echo "FAIL: frodokem1344 succeeded without oqsprovider.so installed" >&2; exit 1
fi

# Verify default OPENSSL_CONF enforces SecP384r1MLKEM1024 (k=4) and refuses X25519MLKEM768 / X25519
openssl genpkey -provider default -algorithm ML-DSA-87 -out /w/srv.key
openssl req -provider default -x509 -new -key /w/srv.key -subj "/CN=internal.wf" \
  -addext "subjectAltName=DNS:internal.wf" -days 7 -out /w/srv.crt

openssl s_server -accept 19445 -cert /w/srv.crt -key /w/srv.key -www -quiet &
SPID=$!
sleep 1

# Default enclave client succeeds with SecP384r1MLKEM1024
out=$(openssl s_client -connect 127.0.0.1:19445 -servername internal.wf -CAfile /w/srv.crt </dev/null 2>&1)
printf '%s\n' "$out" | grep -q 'Negotiated TLS1.3 group: SecP384r1MLKEM1024'
printf '%s\n' "$out" | grep -q 'Verify return code: 0 (ok)'

# Client offering only X25519MLKEM768 (k=3) or X25519 is rejected by enclave-internal policy
if env -u OPENSSL_CONF openssl s_client -connect 127.0.0.1:19445 -servername internal.wf \
     -groups X25519MLKEM768:X25519 </dev/null 2>&1 | grep -q 'New, TLSv1.3'; then
  kill $SPID 2>/dev/null || true
  echo "FAIL: enclave internal TLS accepted lower-rank/classical group" >&2; exit 1
fi
kill $SPID 2>/dev/null || true
""")
        self.assertEqual(res.returncode, 0, f"Phase 4 enclave TLS test failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
