#!/usr/bin/env python3
"""End-to-end verification suite for Wallfacer Dual-Family PQC Hardening (Rev 2).

Covers all 4 phases of the Rev 2 Phased Rollout & Verification Plan plus dedicated
regression tests for Review Findings 1 through 8:
  - Defect 1: Extra unsigned files (including sub/MANIFEST.wfsig2) refused by wf-verify.
  - Defect 2: Per-file sidecar mode refused by inference-entrypoint.sh; model.meta,
              chat_template.jinja, and file-set cryptographically bound in MANIFEST.wfsig2.
  - Defect 3: Exact oqs-provider 0.12.0 FrodoKEM-1344 (p521_frodo1344aes) & HQC-5
              (p521_hqc5) group names; direct cnf load never downgrades to k=3; live
              oqs-provider handshake + wf-tls-policy + pqc-eval multi-family detection.
  - Defect 4: All-digit filenames (e.g. 9 and 10) sign and verify cleanly via LC_ALL=C
              text comparison in awk.
  - Defect 5: wf-keyroll ceremony enforces exact PEM types, PQC algorithm OIDs, self-issued
              root-CA constraints (issuer == subject, CA:TRUE, keyCertSign, AKI == SKI), and
              self-signature — refusing swaps, intermediates (incl. SLH-DSA tls/int.crt and
              same-CN intermediates), non-CA leaves, downgrades, and private keys.
  - Defect 6: Unified canonical DER SHA3-256 fingerprints (SPKI DER for public keys,
              X.509 DER for root certificates, CRLF-invariant) matching bit-for-bit across
              wf-sign/wf-verify manifests, wf-ca, pqc-ca trust, and wf-keyroll.
  - Item 7:   pqc-eval ignores unverified SLH-DSA certs appended to the wire chain, refuses
              non-SLH roots passed to --slh-ca, and distinguishes L3 [MULTI-FAMILY-ROOT]
              (verified SLH-DSA root agility) from session-level L3 [MULTI-FAMILY].
  - Item 8:   gatekeeper-entrypoint.sh unconditionally verifies policy.json (--role config)
              and compose.yaml mounts policy.json.wfsig2 and /trust/artifact-{slh,mldsa}.pub.pem.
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


def host_extra_ca_certs():
    ca_dir = Path("/usr/local/share/ca-certificates")
    if not ca_dir.is_dir():
        return []
    return sorted(p for p in ca_dir.glob("*.crt") if p.is_file())


def build_docker_image(tag: str, dockerfile: Path, context: Path, build_args=None, inject_host_ca_for_builder=False):
    """Build a Docker image. If inject_host_ca_for_builder is True and the host has custom
    proxy CA certificates under /usr/local/share/ca-certificates, copy them into a scratch
    build context so build-stage git/pip can reach upstream without mutating repo files."""
    args = ["docker", "build", "-q", "-t", tag]
    for k, v in (build_args or {}).items():
        args.extend(["--build-arg", f"{k}={v}"])
    extra_cas = host_extra_ca_certs() if inject_host_ca_for_builder else []
    if not extra_cas:
        args.extend(["-f", str(dockerfile), str(context)])
        res = run_cmd(args)
        if res.returncode != 0:
            raise AssertionError(f"docker build {tag} failed:\n{res.stdout}\n{res.stderr}")
        return

    with tempfile.TemporaryDirectory() as td:
        scratch = Path(td) / "ctx"
        shutil.copytree(context, scratch)
        ca_dst = scratch / "_test_extra_cas"
        ca_dst.mkdir()
        for crt in extra_cas:
            shutil.copy2(crt, ca_dst / crt.name)
        di = scratch / ".dockerignore"
        if di.is_file():
            di.write_text(di.read_text() + "\n!_test_extra_cas\n!_test_extra_cas/*\n")
        rel_df = dockerfile.resolve().relative_to(context.resolve())
        scratch_df = scratch / rel_df
        df_text = scratch_df.read_text()
        # Inject proxy CA into builder stages only (never mutates the repository Dockerfile).
        ca_inject = (
            "COPY _test_extra_cas/*.crt /usr/local/share/ca-certificates/\n"
            "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates "
            "&& update-ca-certificates && rm -rf /var/lib/apt/lists/*\n"
        )
        lines = df_text.splitlines(keepends=True)
        out_lines = []
        injected = False
        for ln in lines:
            out_lines.append(ln)
            if not injected and ln.strip().upper().startswith("FROM ") and " AS " in ln.upper():
                out_lines.append("USER root\n")
                out_lines.append(ca_inject)
                injected = True
        scratch_df.write_text("".join(out_lines))
        args.extend(["-f", str(scratch_df), str(scratch)])
        res = run_cmd(args)
        if res.returncode != 0:
            raise AssertionError(f"docker build {tag} failed:\n{res.stdout}\n{res.stderr}")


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
            INFRA / "gateway" / "gateway-openvpn.sh",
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
    """Full containerized verification of Phases 1-4 and Defects 1-6 on Debian 13 (OpenSSL 3.5)."""

    @classmethod
    def setUpClass(cls):
        build_docker_image("wallfacer/base:latest", INFRA / "base" / "Dockerfile", INFRA / "base")
        build_docker_image("wallfacer/pki:latest", INFRA / "pki" / "Dockerfile", INFRA / "pki")
        build_docker_image(
            "wallfacer/keyroll:latest",
            INFRA / "keyroll" / "Dockerfile",
            ROOT,
            inject_host_ca_for_builder=True,
        )

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.work = Path(self.td.name)
        os.chmod(self.work, 0o777)

    def tearDown(self):
        run_cmd([
            "docker", "run", "--rm", "--entrypoint", "sh", "-u", "0:0",
            "-v", f"{self.work}:/w", "wallfacer/base:latest",
            "-c", "rm -rf /w/* /w/.[!.]* 2>/dev/null || true",
        ])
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
        filename replay, and algorithm downgrades."""
        res = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca signing-key artifact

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

# 3. Wrong domain role (--role bundle on gguf artifact) MUST fail closed
if wf-verify --role bundle --policy dual-and \
     --slh-pub /w/pki/keys/artifact-slh.pub.pem \
     --mldsa-pub /w/pki/keys/artifact-mldsa.pub.pem /w/model 2>/dev/null; then
  echo "FAIL: accepted wrong role" >&2; exit 1
fi

# 4. Corrupting ML-DSA-87 signature MUST fail dual-and, while hash-only STILL passes without re-signing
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

# 7. Single-file mode: filename binding, substitute key rejection, and algorithm downgrade rejection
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
        self.assertEqual(res.returncode, 0, f"Phase 1 test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

    def test_defect1_extra_files_and_subdir_manifest_refused(self):
        """Defect 1 Fix: wf-verify skips only the exact top-level signature path; an unsigned
        sub/MANIFEST.wfsig2, any extra unsigned file, or a missing signed file MUST be refused."""
        res = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca signing-key overlay
mkdir -p /w/bundle/sub
printf '1\n' > /w/bundle/SERIAL
printf 'node-a - 10.77.0.2/32\n' > /w/bundle/peers.conf
printf 'peer-data\n' > /w/bundle/sub/peer.txt

wf-sign --role bundle /w/bundle /w/pki/keys/overlay-slh.key /w/pki/keys/overlay-mldsa.key
wf-verify --role bundle --policy dual-and \
  --slh-pub /w/pki/keys/overlay-slh.pub.pem \
  --mldsa-pub /w/pki/keys/overlay-mldsa.pub.pem /w/bundle

# 1. Unsigned sub/MANIFEST.wfsig2 MUST be refused (exit 7) under BOTH policies
printf 'smuggled payload\n' > /w/bundle/sub/MANIFEST.wfsig2
for pol in dual-and hash-only; do
  set +e
  err=$(wf-verify --role bundle --policy "$pol" \
    --slh-pub /w/pki/keys/overlay-slh.pub.pem \
    --mldsa-pub /w/pki/keys/overlay-mldsa.pub.pem /w/bundle 2>&1)
  rc=$?
  set -e
  [ "$rc" -eq 7 ] || { echo "FAIL: sub/MANIFEST.wfsig2 under $pol exited $rc (expected 7): $err" >&2; exit 1; }
  printf '%s\n' "$err" | grep -q 'file set mismatch' || { echo "FAIL: unexpected error: $err" >&2; exit 1; }
done
rm -f /w/bundle/sub/MANIFEST.wfsig2

# 2. Extra unsigned file in top-level directory MUST be refused (exit 7)
printf 'rogue\n' > /w/bundle/extra.bin
set +e
wf-verify --role bundle --policy dual-and \
  --slh-pub /w/pki/keys/overlay-slh.pub.pem \
  --mldsa-pub /w/pki/keys/overlay-mldsa.pub.pem /w/bundle >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 7 ] || { echo "FAIL: extra.bin exited $rc (expected 7)" >&2; exit 1; }
rm -f /w/bundle/extra.bin

# 3. Deleting a signed file MUST be refused (exit 7)
rm -f /w/bundle/sub/peer.txt
set +e
wf-verify --role bundle --policy dual-and \
  --slh-pub /w/pki/keys/overlay-slh.pub.pem \
  --mldsa-pub /w/pki/keys/overlay-mldsa.pub.pem /w/bundle >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 7 ] || { echo "FAIL: missing signed file exited $rc (expected 7)" >&2; exit 1; }
""")
        self.assertEqual(res.returncode, 0, f"Defect 1 test failed:\n{res.stdout}\n{res.stderr}")

    def test_defect2_inference_rejects_sidecar_and_binds_meta_and_template(self):
        """Defect 2 Fix & Phase 2 Gate: inference-entrypoint.sh refuses per-file sidecar .wfsig2,
        edited model.meta, dropped extra files, and swapped signed chat templates; accepts valid
        whole-directory MANIFEST.wfsig2 under dual-and and hash-only within streaming budget."""
        setup = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca signing-key artifact
mkdir -p /w/models/good /w/models/unsigned /w/models/wrongrole /w/models/sidecar \
         /w/models/tampered_meta /w/models/extra_file /w/models/swapped_tpl /w/models/other_model /w/bin

dd if=/dev/zero of=/w/models/good/weights.gguf bs=4194304 count=8 status=none
printf 'name=qwen-test\nquant=Q4_K_M\n' > /w/models/good/model.meta
printf '{{ messages[0].content }}\n' > /w/models/good/chat_template.jinja

cp -r /w/models/good/. /w/models/unsigned/
cp -r /w/models/good/. /w/models/wrongrole/
cp -r /w/models/good/. /w/models/sidecar/

# Valid directory-signed model
wf-sign --role gguf /w/models/good /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

# Wrong-role directory-signed model
wf-sign --role bundle /w/models/wrongrole /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

# Per-file sidecar signed model (no MANIFEST.wfsig2) — MUST be refused
wf-sign --role gguf /w/models/sidecar/weights.gguf /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key
wf-sign --role gguf /w/models/sidecar/chat_template.jinja /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

# Copy of good directory with edited model.meta — MUST be refused
cp -r /w/models/good/. /w/models/tampered_meta/
printf 'name=evil-override\nquant=Q4_K_M\n' > /w/models/tampered_meta/model.meta

# Copy of good directory with extra dropped .bin — MUST be refused
cp -r /w/models/good/. /w/models/extra_file/
printf 'unverified-extra\n' > /w/models/extra_file/extra.bin

# Copy of good directory with chat_template.jinja swapped from another signed model — MUST be refused
printf 'other-gguf\n' > /w/models/other_model/other.gguf
printf 'name=other\n' > /w/models/other_model/model.meta
printf '{{ "INJECTED_TEMPLATE" }}\n' > /w/models/other_model/chat_template.jinja
wf-sign --role gguf /w/models/other_model /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key
cp -r /w/models/good/. /w/models/swapped_tpl/
cp /w/models/other_model/chat_template.jinja /w/models/swapped_tpl/chat_template.jinja

cat > /w/bin/llama-server <<'EOF'
#!/bin/sh
echo "STUB_LLAMA_OK $*"
EOF
chmod 0755 /w/bin/llama-server
cp /w/pki/keys/artifact-slh.pub.pem /w/artifact-slh.pub.pem
cp /w/pki/keys/artifact-mldsa.pub.pem /w/artifact-mldsa.pub.pem
chmod -R a+rX /w/models /w/artifact-*.pub.pem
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

        for bad_case in ("unsigned", "wrongrole", "sidecar", "tampered_meta", "extra_file", "swapped_tpl"):
            r_bad = run_inference_entry(bad_case)
            self.assertNotEqual(r_bad.returncode, 0, f"case '{bad_case}' should have been refused: {r_bad.stdout}")
            self.assertIn("REFUSED", r_bad.stderr, f"case '{bad_case}' stderr: {r_bad.stderr}")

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

    def test_defect3_frodokem_hqc_profile_direct_load_no_downgrade_and_live_oqs_provider(self):
        """Defect 3 Fix & Phase 4 Gate:
        (A) Loading openssl-wallfacer-frodokem.cnf directly without oqsprovider.so MUST NOT
            silently downgrade to X25519MLKEM768 (k=3) — it still enforces SecP384r1MLKEM1024 (k=4).
        (B) With ENABLE_OQS_PROVIDER=1 (liboqs 0.16.0 + oqs-provider 0.12.0), wf-tls-policy
            enables frodokem1344, live TLS 1.3 negotiates p521_frodo1344aes and p521_hqc5,
            and pqc-eval detects both FrodoKEM-1344 (unstructured-lwe) and HQC-5 (code-based)."""
        # Part A: direct load of frodokem.cnf WITHOUT oqsprovider.so -> must NOT downgrade to k=3
        res_no_oqs = self.docker_pki(r"""
wf-tls-policy --check | grep -q 'profile=mlkem1024'

if WF_TLS_KEX_PROFILE=frodokem1344 wf-tls-policy --check 2>/dev/null; then
  echo "FAIL: frodokem1344 succeeded without WF_ENABLE_OQS_PROVIDER=1" >&2; exit 1
fi
if WF_TLS_KEX_PROFILE=frodokem1344 WF_ENABLE_OQS_PROVIDER=1 wf-tls-policy --check 2>/dev/null; then
  echo "FAIL: frodokem1344 succeeded without oqsprovider.so installed" >&2; exit 1
fi

openssl genpkey -provider default -algorithm ML-DSA-87 -out /w/srv.key
openssl req -provider default -x509 -new -key /w/srv.key -subj "/CN=internal.wf" \
  -addext "subjectAltName=DNS:internal.wf" -days 7 -out /w/srv.crt

# Direct load of openssl-wallfacer-frodokem.cnf WITHOUT oqsprovider.so installed:
OPENSSL_CONF=/etc/ssl/openssl-wallfacer-frodokem.cnf openssl s_server \
  -accept 19446 -cert /w/srv.crt -key /w/srv.key -www -quiet &
SPID=$!
sleep 1

# Must still negotiate k=4 SecP384r1MLKEM1024
out=$(env -u OPENSSL_CONF openssl s_client -connect 127.0.0.1:19446 -servername internal.wf \
  -CAfile /w/srv.crt -groups SecP384r1MLKEM1024 </dev/null 2>&1)
printf '%s\n' "$out" | grep -q 'Negotiated TLS1.3 group: SecP384r1MLKEM1024'

# Must REFUSE k=3 X25519MLKEM768 and classical X25519 (no silent fallback to OpenSSL defaults!)
if env -u OPENSSL_CONF openssl s_client -connect 127.0.0.1:19446 -servername internal.wf \
     -groups X25519MLKEM768:X25519 </dev/null 2>&1 | grep -q 'New, TLSv1.3'; then
  kill $SPID 2>/dev/null || true
  echo "FAIL: direct load of openssl-wallfacer-frodokem.cnf downgraded to k=3/classical!" >&2; exit 1
fi
kill $SPID 2>/dev/null || true
""")
        self.assertEqual(res_no_oqs.returncode, 0, f"Defect 3 Part A failed:\n{res_no_oqs.stdout}\n{res_no_oqs.stderr}")

        # Part B: Build real ENABLE_OQS_PROVIDER=1 base image and verify live FrodoKEM-1344 + HQC-5 + pqc-eval
        build_docker_image(
            "wallfacer/base:oqs-test",
            INFRA / "base" / "Dockerfile",
            INFRA / "base",
            build_args={"ENABLE_OQS_PROVIDER": "1"},
            inject_host_ca_for_builder=True,
        )
        res_oqs = run_cmd([
            "docker", "run", "--rm", "--network", "none",
            "-u", "0:0",
            "-e", "WF_ENABLE_OQS_PROVIDER=1",
            "-e", "WF_TLS_KEX_PROFILE=frodokem1344",
            "-v", f"{WEB_INGRESS}:/k:ro",
            "--entrypoint", "bash",
            "wallfacer/base:oqs-test", "-ceu",
            r"""
# 1. wf-tls-policy validates and activates the FrodoKEM-1344 profile cleanly
wf-tls-policy --check | grep -q 'profile=frodokem1344'
eval "$(wf-tls-policy --env)"

# 2. Generate ML-DSA-87 server cert and start s_server using the staged frodokem.cnf
mkdir -p /tmp/oqs && cd /tmp/oqs
env -u OPENSSL_CONF openssl genpkey -provider default -algorithm ML-DSA-87 -out s.key
env -u OPENSSL_CONF openssl req -provider default -x509 -new -key s.key \
  -subj "/CN=frodo.internal" -addext "subjectAltName=DNS:frodo.internal" -days 7 -out s.crt

openssl s_server -accept 19447 -cert s.crt -key s.key -www -quiet &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT
sleep 1

# 3. Default client with frodokem1344 policy negotiates p521_frodo1344aes
out_frodo=$(openssl s_client -connect 127.0.0.1:19447 -servername frodo.internal -CAfile s.crt </dev/null 2>&1)
printf '%s\n' "$out_frodo" | grep -q 'Negotiated TLS1.3 group: p521_frodo1344aes'
printf '%s\n' "$out_frodo" | grep -q 'Verify return code: 0 (ok)'

# 4. Client offering secondary p521_hqc5 negotiates p521_hqc5
out_hqc=$(openssl s_client -connect 127.0.0.1:19447 -servername frodo.internal -CAfile s.crt \
  -groups p521_hqc5 </dev/null 2>&1)
printf '%s\n' "$out_hqc" | grep -q 'Negotiated TLS1.3 group: p521_hqc5'

# 5. Client offering k=3 X25519MLKEM768 is STILL refused
if env -u OPENSSL_CONF openssl s_client -connect 127.0.0.1:19447 -servername frodo.internal \
     -groups X25519MLKEM768 </dev/null 2>&1 | grep -q 'New, TLSv1.3'; then
  echo "FAIL: oqs FrodoKEM server accepted X25519MLKEM768" >&2; exit 1
fi

# 6. pqc-eval with OPENSSL_CONF active probes and detects FrodoKEM-1344 and HQC-5
/k/bin/pqc-eval --format json --timeout 5 --ca s.crt --sni frodo.internal 127.0.0.1:19447 > /tmp/oqs/eval.json
cat /tmp/oqs/eval.json
grep -q '"level":"L3 \[MULTI-FAMILY\]"' /tmp/oqs/eval.json
grep -q '"diversity":"MULTI-FAMILY"' /tmp/oqs/eval.json
grep -q 'p521_frodo1344aes' /tmp/oqs/eval.json
grep -q 'p521_hqc5' /tmp/oqs/eval.json
grep -q 'unstructured-lwe' /tmp/oqs/eval.json
grep -q 'code-based' /tmp/oqs/eval.json
""",
        ])
        self.assertEqual(res_oqs.returncode, 0, f"Defect 3 Part B (live oqs-provider) failed:\n{res_oqs.stdout}\n{res_oqs.stderr}")

    def test_defect4_all_digit_filenames_sign_and_verify(self):
        """Defect 4 Fix: directories containing all-digit filenames (e.g. 9 and 10) sign and
        verify cleanly under LC_ALL=C lexicographical order without awk numeric comparison failure."""
        res = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca signing-key bundle
mkdir -p /w/digits/sub
for f in 01 2 9 10 100 sub/9 sub/10; do
  printf 'payload-%s\n' "$f" > "/w/digits/$f"
done

wf-sign --role bundle /w/digits /w/pki/keys/bundle-slh.key /w/pki/keys/bundle-mldsa.key
wf-verify --role bundle --policy dual-and \
  --slh-pub /w/pki/keys/bundle-slh.pub.pem \
  --mldsa-pub /w/pki/keys/bundle-mldsa.pub.pem /w/digits
wf-verify --role bundle --policy hash-only \
  --slh-pub /w/pki/keys/bundle-slh.pub.pem /w/digits
""")
        self.assertEqual(res.returncode, 0, f"Defect 4 test failed:\n{res.stdout}\n{res.stderr}")

    def test_defect5_ceremony_enforces_exact_algorithms_and_rejects_swaps(self):
        """Defect 5 Fix (incl. root-CA invariant): wf-keyroll ceremony validates exact PEM block
        types, ASN.1 DER PQC algorithm OIDs, self-issued root-CA constraints (issuer == subject,
        basicConstraints CA:TRUE, keyUsage keyCertSign, AKI == SKI), and self-signature — refusing
        swapped roots/keys, intermediates (incl. SLH-DSA tls/int.crt and same-CN intermediates),
        self-signed non-CA leaves, wrong PEM types, downgrades, and private keys."""
        pki_res = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca init-root "Cold Root A SLH"
wf-ca init-bridge-root "Cold Root B MLDSA"
wf-ca init-tls "Enclave SLH Int CA"
wf-ca signing-key artifact

# Downgraded ML-DSA-65 pubkey
openssl genpkey -provider default -algorithm ML-DSA-65 -out /w/mldsa65.key
openssl pkey -provider default -in /w/mldsa65.key -pubout -out /w/mldsa65.pub.pem

# Cross-signed ML-DSA-87 web intermediate (produces both -by-slh and -by-mldsa)
openssl genpkey -provider default -algorithm ML-DSA-87 -out /w/web-int.key
openssl req -provider default -new -key /w/web-int.key -subj "/CN=Web Int" -out /w/web-int.csr
wf-ca cross-sign-web-int /w/web-int.csr /w/web --permit-dns example.org

# Self-signed SLH-DSA non-CA end-entity leaf (issuer == subject, alg == SLH-DSA, but CA:FALSE)
openssl genpkey -provider default -algorithm SLH-DSA-SHA2-256s -out /w/slh-leaf.key
openssl req -provider default -x509 -new -key /w/slh-leaf.key -subj "/CN=Self Signed SLH Leaf" -days 30 \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -out /w/slh-leaf.crt

# Same-CN SLH-DSA intermediate signed by Cold Root A (issuer == subject AND CA:TRUE, but signed by different key!)
openssl genpkey -provider default -algorithm SLH-DSA-SHA2-256s -out /w/samecn-int.key
openssl req -provider default -new -key /w/samecn-int.key -subj "/CN=Cold Root A SLH" -out /w/samecn-int.csr
cat > /w/samecn.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF
openssl x509 -provider default -req -in /w/samecn-int.csr \
  -CA /w/pki/root/root.crt -CAkey /w/pki/root/root.key -CAcreateserial \
  -days 30 -extfile /w/samecn.ext -out /w/samecn-int.crt

chmod -R a+rX /w/pki /w/web /w/mldsa65.pub.pem /w/slh-leaf.crt /w/samecn-int.crt
""")
        self.assertEqual(pki_res.returncode, 0, pki_res.stderr)

        # Corrupt 1 byte inside the final signature BIT STRING of a genuine Cold Root A
        # (issuer == subject, CA:TRUE, keyUsage, SKI, and OIDs remain 100% valid — only -check_ss_sig catches it)
        import base64 as _b64
        root_a_pem = (self.work / "pki" / "root" / "root.crt").read_text()
        b64_body = "".join(ln.strip() for ln in root_a_pem.splitlines() if ln.strip() and not ln.startswith("-----"))
        der_ba = bytearray(_b64.b64decode(b64_body))
        der_ba[-10] ^= 0xFF
        corrupt_b64 = _b64.encodebytes(bytes(der_ba)).decode("ascii")
        (self.work / "corrupt-sig-root-a.crt").write_text(
            "-----BEGIN CERTIFICATE-----\n" + corrupt_b64 + "-----END CERTIFICATE-----\n"
        )
        os.chmod(self.work / "corrupt-sig-root-a.crt", 0o644)

        slh_root = "/w/pki/root/root.crt"
        mld_root = "/w/pki/root-mldsa/root.crt"
        slh_pub = "/w/pki/keys/artifact-slh.pub.pem"
        mld_pub = "/w/pki/keys/artifact-mldsa.pub.pem"

        bad_invocations = [
            ("swapped roots", mld_root, slh_root, slh_pub, mld_pub),
            ("swapped artifact pubkeys", slh_root, mld_root, mld_pub, slh_pub),
            ("pubkey passed as slh root", slh_pub, mld_root, slh_pub, mld_pub),
            ("cert passed as mldsa pubkey", slh_root, mld_root, slh_pub, mld_root),
            ("downgraded ML-DSA-65 pubkey", slh_root, mld_root, slh_pub, "/w/mldsa65.pub.pem"),
            ("SLH-DSA Enclave Int CA passed as Cold Root A", "/w/pki/tls/int.crt", mld_root, slh_pub, mld_pub),
            ("self-signed SLH-DSA non-CA leaf passed as Cold Root A", "/w/slh-leaf.crt", mld_root, slh_pub, mld_pub),
            ("same-CN SLH-DSA intermediate passed as Cold Root A", "/w/samecn-int.crt", mld_root, slh_pub, mld_pub),
            ("corrupted signature on genuine Cold Root A", "/w/corrupt-sig-root-a.crt", mld_root, slh_pub, mld_pub),
            ("ML-DSA int signed by ML-DSA passed as Cold Root B", slh_root, "/w/web/web-mldsa-int-by-mldsa.crt.pem", slh_pub, mld_pub),
            ("cross-signed int passed as ML-DSA root", slh_root, "/w/web/web-mldsa-int-by-slh.crt.pem", slh_pub, mld_pub),
            ("private key passed as slh pubkey", slh_root, mld_root, "/w/pki/keys/artifact-slh.key", mld_pub),
        ]
        for label, r_a, r_b, p_a, p_b in bad_invocations:
            res = self.docker_keyroll(
                "ceremony",
                "--slh-root", r_a, "--mldsa-root", r_b,
                "--slh-pub", p_a, "--mldsa-pub", p_b,
                "-o", "",
            )
            self.assertNotEqual(res.returncode, 0, f"ceremony accepted invalid input ({label}): {res.stdout}")
            self.assertIn("REFUSED", res.stderr, f"ceremony ({label}) missing REFUSED: {res.stderr}")
            if "corrupted signature" in label:
                self.assertIn("self-signature", res.stderr, f"expected self-signature refusal: {res.stderr}")

        # Missing or older OpenSSL (< 3.5) on PATH MUST fail closed instead of skipping verification
        old_ossl_dir = self.work / "old_ossl"
        old_ossl_dir.mkdir(exist_ok=True)
        stub_ossl = old_ossl_dir / "openssl"
        stub_ossl.write_text("#!/bin/sh\necho 'OpenSSL 3.0.13 30 Jan 2024'\n")
        os.chmod(stub_ossl, 0o755)
        old_res = run_cmd([
            "docker", "run", "--rm", "--network", "none",
            "-u", f"{os.getuid()}:{os.getgid()}",
            "-e", "PATH=/w/old_ossl:/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
            "-v", f"{self.work}:/w",
            "wallfacer/keyroll:latest",
            "wf-keyroll", "ceremony",
            "--slh-root", slh_root, "--mldsa-root", mld_root,
            "--slh-pub", slh_pub, "--mldsa-pub", mld_pub,
            "-o", "",
        ])
        self.assertNotEqual(old_res.returncode, 0, f"ceremony succeeded with OpenSSL 3.0 stub: {old_res.stdout}")
        self.assertIn("OpenSSL >= 3.5", old_res.stderr, f"expected OpenSSL >= 3.5 error: {old_res.stderr}")

        # Valid inputs succeed cleanly
        ok = self.docker_keyroll(
            "ceremony",
            "--slh-root", slh_root, "--mldsa-root", mld_root,
            "--slh-pub", slh_pub, "--mldsa-pub", mld_pub,
            "-o", "/w/ceremony.pdf", "--log", "/w/ceremony.json",
        )
        self.assertEqual(ok.returncode, 0, f"valid ceremony failed: {ok.stderr}")

    def test_defect6_unified_der_fingerprints_across_all_tools_and_line_endings(self):
        """Defect 6 Fix: SPKI DER SHA3-256 for public keys and X.509 DER SHA3-256 for root
        certificates match bit-for-bit across wf-sign/.wfsig2 manifests, wf-ca, pqc-ca trust,
        and wf-keyroll ceremony/encode/decode, and remain invariant under CRLF line endings."""
        res = self.docker_pki(r"""
export WF_PKI=/w/pki
export PQC_CA_DIR=/w/pqcca
wf-ca init-root "Unified SLH Cold Root A" > /w/init_root_a.out
wf-ca init-bridge-root "Unified MLDSA Cold Root B" > /w/init_root_b.out
wf-ca signing-key artifact > /w/signing_key.out

# Sign an artifact so we can compare MANIFEST.wfsig2 SPKI DER SHA3-256 directly
mkdir -p /w/art
printf 'artifact-payload\n' > /w/art/payload.bin
wf-sign --role container /w/art /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

# Ground-truth OpenSSL DER SHA3-256 values
GT_ROOT_A=$(openssl x509 -provider default -in /w/pki/root/root.crt -outform DER | openssl dgst -provider default -sha3-256 -r | awk '{print toupper($1)}')
GT_ROOT_B=$(openssl x509 -provider default -in /w/pki/root-mldsa/root.crt -outform DER | openssl dgst -provider default -sha3-256 -r | awk '{print toupper($1)}')
GT_PUB_SLH=$(openssl pkey -provider default -pubin -in /w/pki/keys/artifact-slh.pub.pem -outform DER | openssl dgst -provider default -sha3-256 -r | awk '{print toupper($1)}')
GT_PUB_MLD=$(openssl pkey -provider default -pubin -in /w/pki/keys/artifact-mldsa.pub.pem -outform DER | openssl dgst -provider default -sha3-256 -r | awk '{print toupper($1)}')

# 1. wf-sign / .wfsig2 manifest matches ground-truth SPKI DER SHA3-256
grep -qx "slh_dsa_spki_sha3_256=$GT_PUB_SLH" /w/art/MANIFEST.wfsig2
grep -qx "ml_dsa_spki_sha3_256=$GT_PUB_MLD" /w/art/MANIFEST.wfsig2

# 2. wf-ca init-root / init-bridge-root / signing-key / fingerprint match ground-truth DER SHA3-256
grep -q "$GT_ROOT_A" /w/init_root_a.out
grep -q "$GT_ROOT_B" /w/init_root_b.out
grep -q "$GT_PUB_SLH" /w/signing_key.out
grep -q "$GT_PUB_MLD" /w/signing_key.out
wf-ca fingerprint /w/pki/root/root.crt | grep -q "$GT_ROOT_A"
wf-ca fingerprint /w/pki/root-mldsa/root.crt | grep -q "$GT_ROOT_B"
wf-ca fingerprint /w/pki/keys/artifact-slh.pub.pem | grep -q "$GT_PUB_SLH"
wf-ca fingerprint /w/pki/keys/artifact-mldsa.pub.pem | grep -q "$GT_PUB_MLD"

# 3. CRLF (\r\n) copies with extra blank lines produce the EXACT SAME wf-ca fingerprint
sed 's/$/\r/' /w/pki/root/root.crt > /w/root_a_crlf.crt
printf '\r\n' >> /w/root_a_crlf.crt
sed 's/$/\r/' /w/pki/keys/artifact-slh.pub.pem > /w/pub_slh_crlf.pem
printf '\r\n' >> /w/pub_slh_crlf.pem
wf-ca fingerprint /w/root_a_crlf.crt | grep -q "$GT_ROOT_A"
wf-ca fingerprint /w/pub_slh_crlf.pem | grep -q "$GT_PUB_SLH"

# 4. pqc-ca trust FINGERPRINTS emits X.509 DER SHA3-256 for both Cold Root A and Cold Root B
/k/bin/pqc-ca init-root "PQC-CA Unified Root" >/dev/null 2>&1
PQC_GT_SLH=$(openssl x509 -provider default -in /w/pqcca/trust/pqc-slh-root.pem -outform DER | openssl dgst -provider default -sha3-256 -r | awk '{print toupper($1)}')
PQC_GT_MLD=$(openssl x509 -provider default -in /w/pqcca/trust/pqc-web-root.pem -outform DER | openssl dgst -provider default -sha3-256 -r | awk '{print toupper($1)}')
grep -q "$PQC_GT_SLH" /w/pqcca/trust/FINGERPRINTS
grep -q "$PQC_GT_MLD" /w/pqcca/trust/FINGERPRINTS

cat > /w/ground_truth.json <<EOF
{
  "root_a": "$GT_ROOT_A",
  "root_b": "$GT_ROOT_B",
  "pub_slh": "$GT_PUB_SLH",
  "pub_mld": "$GT_PUB_MLD",
  "pqc_slh": "$PQC_GT_SLH",
  "pqc_mld": "$PQC_GT_MLD"
}
EOF
chmod -R a+rX /w/pki /w/pqcca /w/root_a_crlf.crt /w/pub_slh_crlf.pem /w/ground_truth.json
""", extra_args=["-v", f"{WEB_INGRESS}:/k:ro"])
        self.assertEqual(res.returncode, 0, f"Defect 6 setup failed:\n{res.stdout}\n{res.stderr}")

        gt = json.loads((self.work / "ground_truth.json").read_text())

        # 5. wf-keyroll ceremony matches ground-truth DER SHA3-256 even on CRLF inputs!
        cer = self.docker_keyroll(
            "ceremony",
            "--slh-root", "/w/root_a_crlf.crt",
            "--mldsa-root", "/w/pki/root-mldsa/root.crt",
            "--slh-pub", "/w/pub_slh_crlf.pem",
            "--mldsa-pub", "/w/pki/keys/artifact-mldsa.pub.pem",
            "-o", "/w/ceremony_unified.pdf",
            "--log", "/w/ceremony_unified.json",
        )
        self.assertEqual(cer.returncode, 0, cer.stderr)
        audit = json.loads((self.work / "ceremony_unified.json").read_text())
        self.assertEqual(audit["cold_root_a"]["sha3_256"], gt["root_a"])
        self.assertEqual(audit["cold_root_b"]["sha3_256"], gt["root_b"])
        self.assertEqual(audit["artifact_slh_pub"]["sha3_256"], gt["pub_slh"])
        self.assertEqual(audit["artifact_mldsa_pub"]["sha3_256"], gt["pub_mld"])

        # 6. wf-keyroll decode --expect <SPKI_DER_SHA3> succeeds directly from the A4 ceremony PDF
        dec = self.docker_keyroll(
            "decode", "/w/ceremony_unified.pdf",
            "--kid", audit["artifact_slh_pub"]["kid"],
            "--expect", gt["pub_slh"],
            "-o", "/w/decoded_slh.pub.pem",
        )
        self.assertEqual(dec.returncode, 0, dec.stderr)

        # 7. wf-keyroll encode + verify --expect <X509_DER_SHA3> matches pqc-ca trust FINGERPRINTS
        enc = self.docker_keyroll(
            "encode", "/w/pqcca/trust/pqc-slh-root.pem",
            "-o", "", "--frames-out", "/w/pqc_slh_root.txt",
        )
        self.assertEqual(enc.returncode, 0, enc.stderr)
        ver = self.docker_keyroll("verify", "/w/pqc_slh_root.txt", "--expect", gt["pqc_slh"])
        self.assertEqual(ver.returncode, 0, ver.stderr)

    def test_phase3_dual_root_pki_and_ceremony_keyroll_roundtrip(self):
        """Phase 3 Gate: wf-ca SLH-DSA Cold Root A + pure SLH-DSA Enclave Int CA + ML-KEM-1024 +
        cross-certified Web Edge Int CA verified independently against both roots, and wf-keyroll
        ceremony A4 PDF 300-dpi scan round-trip."""
        pki_res = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca init-root "Wallfacer Enclave SLH Cold Root A"
wf-ca init-bridge-root "Wallfacer Web ML-DSA Bridge Root B"
wf-ca init-tls "Wallfacer Enclave SLH Int CA 2026"
wf-ca signing-key artifact
wf-ca kem-key enclave-internal

openssl pkey -provider default -pubin -in /w/pki/keys/enclave-internal-mlkem1024.pub.pem -text -noout \
  | head -n 1 | grep -qx 'ML-KEM-1024 Public-Key:'

openssl genpkey -provider default -algorithm SLH-DSA-SHA2-256s -out /w/enclave-api.key
openssl req -provider default -new -key /w/enclave-api.key -subj "/CN=api.wallfacer.internal" \
  -addext "subjectAltName=DNS:api.wallfacer.internal" -out /w/enclave-api.csr
wf-ca sign-csr /w/enclave-api.csr /w/enclave-api.crt 14
openssl verify -provider default -x509_strict -verify_hostname api.wallfacer.internal \
  -CAfile /w/pki/root/root.crt -untrusted /w/pki/tls/int.crt /w/enclave-api.crt

openssl genpkey -provider default -algorithm ML-DSA-87 -out /w/web-int.key
openssl req -provider default -new -key /w/web-int.key -subj "/CN=Wallfacer Web Edge Int CA" -out /w/web-int.csr
wf-ca cross-sign-web-int /w/web-int.csr /w/web --permit-dns example.org,wallfacer.io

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

openssl verify -provider default -x509_strict -verify_hostname app.wallfacer.io \
  -CAfile /w/pki/root/root.crt -untrusted /w/web/web-mldsa-int-by-slh.crt.pem /w/web-leaf.crt
openssl verify -provider default -x509_strict -verify_hostname app.wallfacer.io \
  -CAfile /w/pki/root-mldsa/root.crt -untrusted /w/web/web-mldsa-int-by-mldsa.crt.pem /w/web-leaf.crt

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
        self.assertEqual(audit["cold_root_a"]["algorithm"], "SLH-DSA-SHA2-256s")
        self.assertEqual(audit["cold_root_b"]["algorithm"], "ML-DSA-87")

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

    def test_item7_pqc_eval_ignores_unverified_slh_and_distinguishes_root_agility(self):
        """Item 7 Fix: pqc-eval MUST NOT credit an unverified SLH-DSA certificate appended to the
        wire chain (with or without --ca), refuses non-SLH roots passed to --slh-ca, and grades
        verified SLH-DSA cross-certification over a module-lattice session as L3 [MULTI-FAMILY-ROOT]
        rather than session-level L3 [MULTI-FAMILY]."""
        res = self.docker_pki(r"""
export PQC_CA_DIR=/w/pqcca
/k/bin/pqc-ca init-root "Item7 Web Root" >/dev/null 2>&1
/k/bin/pqc-ca init-int "Item7 Web Int" --permit-dns item7.test >/dev/null 2>&1
/k/bin/pqc-ca issue site item7.test --out /w/leaves >/dev/null 2>&1

# Create a rogue self-signed SLH-DSA-SHA2-256s certificate and append it to the server chain
openssl genpkey -provider default -algorithm SLH-DSA-SHA2-256s -out /w/rogue-slh.key
openssl req -provider default -x509 -new -key /w/rogue-slh.key -subj "/CN=Rogue SLH Spoof" -days 7 \
  -addext "basicConstraints=critical,CA:TRUE" -out /w/rogue-slh.crt
cat /w/leaves/site/chain.pem /w/rogue-slh.crt > /w/extra-chain.pem

# Start a PQC-only TLS 1.3 s_server serving the ML-DSA leaf + int + appended rogue SLH-DSA cert
env -u OPENSSL_CONF openssl s_server -accept 19449 \
  -cert /w/leaves/site/cert.pem -cert_chain /w/extra-chain.pem -key /w/leaves/site/privkey.pem \
  -groups X25519MLKEM768:SecP384r1MLKEM1024 -tls1_3 -www -quiet &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT
sleep 1

# 1. No CA passed: appended unverified SLH-DSA cert MUST be ignored -> L3 [LATTICE-ONLY]
/k/bin/pqc-eval --format json --timeout 5 --sni item7.test 127.0.0.1:19449 > /w/eval_noca.json
grep -q '"level":"L3 \[LATTICE-ONLY\]"' /w/eval_noca.json
grep -q '"diversity":"LATTICE-ONLY"' /w/eval_noca.json
grep -q '"pqc_families":"module-lattice"' /w/eval_noca.json
grep -q 'unverified SLH-DSA certificate in chain ignored' /w/eval_noca.json

# 2. Only ML-DSA Bridge Root B passed (--ca): appended rogue SLH-DSA cert STILL MUST be ignored
/k/bin/pqc-eval --format json --timeout 5 --ca /w/pqcca/trust/pqc-web-root.pem \
  --sni item7.test 127.0.0.1:19449 > /w/eval_mldca.json
grep -q '"level":"L3 \[LATTICE-ONLY\]"' /w/eval_mldca.json
grep -q '"diversity":"LATTICE-ONLY"' /w/eval_mldca.json
grep -q '"pqc_verify":"ok"' /w/eval_mldca.json
grep -q 'unverified SLH-DSA certificate in chain ignored' /w/eval_mldca.json

# 3. Passing ML-DSA root as --slh-ca MUST be flagged not-slh-ca and stay L3 [LATTICE-ONLY]
/k/bin/pqc-eval --format json --timeout 5 --ca /w/pqcca/trust/pqc-web-root.pem \
  --slh-ca /w/pqcca/trust/pqc-web-root.pem --sni item7.test 127.0.0.1:19449 > /w/eval_badslhca.json
grep -q '"level":"L3 \[LATTICE-ONLY\]"' /w/eval_badslhca.json
grep -q '"slh_verify":"not-slh-ca"' /w/eval_badslhca.json

# 4. Passing real pinned SLH-DSA Cold Root A + cross-cert verifies root agility -> L3 [MULTI-FAMILY-ROOT]
/k/bin/pqc-eval --format json --timeout 5 \
  --ca /w/pqcca/trust/pqc-web-root.pem \
  --slh-ca /w/pqcca/trust/pqc-slh-root.pem \
  --slh-cross-cert /w/pqcca/trust/web-mldsa-int-by-slh.crt.pem \
  --sni item7.test 127.0.0.1:19449 > /w/eval_slhroot.json
grep -q '"level":"L3 \[MULTI-FAMILY-ROOT\]"' /w/eval_slhroot.json
grep -q '"diversity":"MULTI-FAMILY-ROOT"' /w/eval_slhroot.json
grep -q '"pqc_families":"module-lattice,hash-based-root"' /w/eval_slhroot.json
grep -q '"slh_verify":"ok"' /w/eval_slhroot.json
grep -q 'root-swap agility only' /w/eval_slhroot.json
""", extra_args=["-v", f"{WEB_INGRESS}:/k:ro"])
        self.assertEqual(res.returncode, 0, f"Item 7 test failed:\n{res.stdout}\n{res.stderr}")

    def test_item8_gatekeeper_requires_signed_policy_and_compose_mounts_trust(self):
        """Item 8 Fix: compose.yaml mounts policy.json.wfsig2 and /trust/artifact-{slh,mldsa}.pub.pem
        into gatekeeper, and gatekeeper-entrypoint.sh unconditionally requires a valid --role config
        dual-family signature (deleting policy.json.wfsig2 fails closed)."""
        compose_text = (INFRA / "compose.yaml").read_text()
        gk_section = compose_text.split("  gatekeeper:\n", 1)[1].split("\n  inference:\n", 1)[0]
        for expected_mount in (
            "./runtime/policy.json:/etc/wallfacer/policy.json:ro",
            "./runtime/policy.json.wfsig2:/etc/wallfacer/policy.json.wfsig2:ro",
            "./runtime/trust/artifact-slh.pub.pem:/trust/artifact-slh.pub.pem:ro",
            "./runtime/trust/artifact-mldsa.pub.pem:/trust/artifact-mldsa.pub.pem:ro",
        ):
            self.assertIn(expected_mount, gk_section, f"compose.yaml gatekeeper missing mount: {expected_mount}")

        setup = self.docker_pki(r"""
export WF_PKI=/w/pki
wf-ca signing-key artifact
mkdir -p /w/gk/good /w/gk/nosig /w/gk/tampered /w/gk/wrongrole /w/gk/hashonly /w/gk/merlin /w/gk/opt /w/gk/bin

printf '{"tools":{}}\n' > /w/gk/good/policy.json
cp /w/gk/good/policy.json /w/gk/nosig/policy.json
cp /w/gk/good/policy.json /w/gk/tampered/policy.json
cp /w/gk/good/policy.json /w/gk/wrongrole/policy.json
cp /w/gk/good/policy.json /w/gk/hashonly/policy.json

# Valid --role config signature
wf-sign --role config /w/gk/good/policy.json /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

# Tampered policy with original signature
cp /w/gk/good/policy.json.wfsig2 /w/gk/tampered/policy.json.wfsig2
printf '{"tools":{"evil":{}}}\n' > /w/gk/tampered/policy.json

# Wrong role (--role gguf instead of --role config)
wf-sign --role gguf /w/gk/wrongrole/policy.json /w/pki/keys/artifact-slh.key /w/pki/keys/artifact-mldsa.key

# Corrupted ML-DSA signature for hash-only fallback verification
awk '
  /^-----BEGIN ML-DSA-87 SIGNATURE-----$/ { print; in_m=1; next }
  in_m { print "AAAA" substr($0, 5); in_m=0; next }
  { print }
' /w/gk/good/policy.json.wfsig2 > /w/gk/hashonly/policy.json.wfsig2

# Valid Merlin checkpoint stub + stub python3
printf 'merlin-weights\n' > /w/gk/merlin/model.safetensors
(cd /w/gk/merlin && sha256sum model.safetensors > EXPECTED.sha256)
: > /w/gk/opt/gatekeeper.py
cat > /w/gk/bin/python3 <<'EOF'
#!/bin/sh
echo "STUB_GATEKEEPER_OK $*"
EOF
chmod 0755 /w/gk/bin/python3
cp /w/pki/keys/artifact-slh.pub.pem /w/artifact-slh.pub.pem
cp /w/pki/keys/artifact-mldsa.pub.pem /w/artifact-mldsa.pub.pem
chmod -R a+rX /w/gk /w/artifact-*.pub.pem
""")
        self.assertEqual(setup.returncode, 0, setup.stderr)

        def run_gk(case_dir, policy="dual-and"):
            return run_cmd([
                "docker", "run", "--rm", "--network", "none", "--read-only",
                "--tmpfs", "/tmp:size=32m,mode=1777",
                "-e", f"WF_VERIFY_POLICY={policy}",
                "-e", "WF_MERLIN_DIR=/opt/merlin-model",
                "-e", "PATH=/w/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "-v", f"{self.work / 'gk' / case_dir}:/etc/wallfacer:ro",
                "-v", f"{self.work / 'gk' / 'merlin'}:/opt/merlin-model:ro",
                "-v", f"{self.work / 'gk' / 'opt'}:/opt/gatekeeper:ro",
                "-v", f"{self.work / 'gk' / 'bin'}:/w/bin:ro",
                "-v", f"{self.work / 'artifact-slh.pub.pem'}:/trust/artifact-slh.pub.pem:ro",
                "-v", f"{self.work / 'artifact-mldsa.pub.pem'}:/trust/artifact-mldsa.pub.pem:ro",
                "-v", f"{INFRA / 'gatekeeper' / 'gatekeeper-entrypoint.sh'}:/usr/local/bin/gatekeeper-entrypoint.sh:ro",
                "wallfacer/base:latest",
                "/usr/local/bin/gatekeeper-entrypoint.sh",
            ])

        # Deleting policy.json.wfsig2, tampering policy.json, wrong role, or bad ML-DSA sig under dual-and MUST fail closed
        for bad_case in ("nosig", "tampered", "wrongrole", "hashonly"):
            r_bad = run_gk(bad_case, policy="dual-and")
            self.assertNotEqual(r_bad.returncode, 0, f"gatekeeper accepted bad case '{bad_case}': {r_bad.stdout}")
            self.assertIn("REFUSED", r_bad.stderr, f"gatekeeper bad case '{bad_case}' stderr: {r_bad.stderr}")

        # Valid signed policy.json passes under dual-and
        r_ok = run_gk("good", policy="dual-and")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertIn("STUB_GATEKEEPER_OK", r_ok.stdout)

        # Corrupted ML-DSA signature still passes under zero-resign hash-only emergency fallback
        r_ho = run_gk("hashonly", policy="hash-only")
        self.assertEqual(r_ho.returncode, 0, r_ho.stderr)
        self.assertIn("STUB_GATEKEEPER_OK", r_ho.stdout)


if __name__ == "__main__":
    unittest.main()
