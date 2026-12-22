#!/usr/bin/env python3
"""Unit, fail-closed guard, and live E2E tests for Wallfacer's OpenVPN legacy gateway option."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INFRA = ROOT / "infrastructure"
GATEWAY_DIR = INFRA / "gateway"
WF_CA = INFRA / "pki" / "wf-ca"
KEYROLL_SCRIPT = ROOT / "wallfacer_paper_keyroll.py"

HAS_DOCKER = shutil.which("docker") is not None
HAS_TUN = Path("/dev/net/tun").exists()

spec = importlib.util.spec_from_file_location("wallfacer_paper_keyroll", KEYROLL_SCRIPT)
kr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kr)


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(cmd, cwd=cwd, env=run_env, capture_output=True, text=True)


def wait_for_log(container: str, needle: str, timeout_s: float = 25.0) -> str:
    deadline = time.time() + timeout_s
    last = ""
    while time.time() < deadline:
        res = run_cmd(["docker", "logs", container])
        combined = (res.stdout or "") + (res.stderr or "")
        last = combined
        if needle in combined:
            return combined
        time.sleep(0.5)
    return last


def wait_for_exit(container: str, timeout_s: float = 15.0) -> tuple[int, str]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        st = run_cmd(["docker", "inspect", "--format", "{{.State.Running}} {{.State.ExitCode}}", container])
        if st.returncode == 0:
            parts = st.stdout.strip().split()
            if len(parts) == 2 and parts[0] == "false":
                logs = run_cmd(["docker", "logs", container])
                return int(parts[1]), (logs.stdout or "") + (logs.stderr or "")
        time.sleep(0.3)
    logs = run_cmd(["docker", "logs", container])
    return -1, (logs.stdout or "") + (logs.stderr or "")


def rm_containers(*names: str) -> None:
    for name in names:
        run_cmd(["docker", "rm", "-f", name])


def chmod_tree(path: Path) -> None:
    for p in path.rglob("*"):
        try:
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        except OSError:
            pass


class OpenVPNStaticAndKeyrollTests(unittest.TestCase):
    def test_shell_syntax_checks(self) -> None:
        self.assertEqual(run_cmd(["sh", "-n", str(WF_CA)]).returncode, 0)
        for s in (GATEWAY_DIR / "gateway-entrypoint.sh", GATEWAY_DIR / "gateway-openvpn.sh"):
            res = run_cmd(["bash", "-n", str(s)])
            self.assertEqual(res.returncode, 0, f"bash -n failed on {s}: {res.stderr}")

    def test_keyroll_detects_and_guards_openvpn_secret_keys(self) -> None:
        samples = [
            (
                b"#\n# 2048 bit OpenVPN static key\n#\n"
                b"-----BEGIN OpenVPN tls-crypt-v2 server key-----\n"
                b"AAAA\n-----END OpenVPN tls-crypt-v2 server key-----\n",
                "tls-crypt-v2 server",
            ),
            (
                b"# client wrapper key\n"
                b"-----BEGIN OpenVPN tls-crypt-v2 client key-----\n"
                b"BBBB\n-----END OpenVPN tls-crypt-v2 client key-----\n",
                "tls-crypt-v2 client",
            ),
            (
                b"#\n# 2048 bit OpenVPN static key\n#\n"
                b"-----BEGIN OpenVPN Static key V1-----\n"
                b"00112233\n-----END OpenVPN Static key V1-----\n",
                "Static",
            ),
        ]
        for body, substr in samples:
            label, klass = kr.detect_key_type(body)
            self.assertEqual(klass, "secret-key", f"expected secret-key for {substr}, got {klass}")
            self.assertIn("OpenVPN", label)

        # CLI must refuse encode without --allow-secret and round-trip with --allow-secret --seal
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            tc = tmp / "tls-crypt-v2.key"
            tc_bytes = (
                b"#\n# OpenVPN tls-crypt-v2 server key\n#\n"
                b"-----BEGIN OpenVPN tls-crypt-v2 server key-----\n"
                + b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY=\n" * 6
                + b"-----END OpenVPN tls-crypt-v2 server key-----\n"
            )
            tc.write_bytes(tc_bytes)

            refused = run_cmd([
                "python3", str(KEYROLL_SCRIPT),
                "encode", str(tc), "-o", str(tmp / "refused.pdf"),
            ])
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("allow-secret", refused.stderr)

            pw = tmp / "seal.pass"
            pw.write_text("ovpn-qr-seal-pass\n", encoding="utf-8")
            frames = tmp / "frames.txt"
            # Try full CLI encode if segno/reportlab are installed; otherwise test exact frame pipeline directly.
            enc = run_cmd([
                "python3", str(KEYROLL_SCRIPT),
                "encode", str(tc), "-o", str(tmp / "tc.pdf"),
                "--frames-out", str(frames),
                "--allow-secret", "--seal",
                "--passphrase-file", str(pw),
            ])
            if enc.returncode != 0 and ("segno" in enc.stderr or "reportlab" in enc.stderr):
                sealed = kr.seal_payload(tc_bytes, "ovpn-qr-seal-pass")
                built, _ = kr.build_frames(
                    sealed,
                    "OpenVPN tls-crypt-v2 server SECRET key",
                    "secret-key",
                    40,
                    "M",
                    capacity=3391,
                    sealed=True,
                    key_len=len(tc_bytes),
                    key_sha3_256=kr.fingerprint(tc_bytes),
                )
                frames.write_text("\n".join(built) + "\n", encoding="ascii")
            else:
                self.assertEqual(enc.returncode, 0, enc.stderr)

            out = tmp / "rebuilt.key"
            dec = run_cmd([
                "python3", str(KEYROLL_SCRIPT),
                "decode", str(frames), "-o", str(out),
                "--passphrase-file", str(pw),
                "--expect", kr.fingerprint(tc_bytes),
                "--write-checksum",
            ])
            self.assertEqual(dec.returncode, 0, dec.stderr)
            self.assertEqual(out.read_bytes(), tc_bytes)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertTrue((tmp / "rebuilt.key.sha3_256").is_file())

    def test_compose_openvpn_override_hardening(self) -> None:
        if shutil.which("docker") is None:
            self.skipTest("docker not available")
        env = {
            "WF_PUBLIC_IF": "eth0",
            "RENDER_GID": "0",
            "WF_UI_BIND": "10.77.0.1",
            "WF_SECRET_DIR": "./runtime/secret/openvpn",
        }
        res = run_cmd(
            ["docker", "compose", "-f", "compose.yaml", "-f", "compose.openvpn.yaml", "config", "--format", "json"],
            cwd=INFRA,
            env=env,
        )
        self.assertEqual(res.returncode, 0, f"docker compose config failed:\n{res.stderr}")
        cfg = json.loads(res.stdout)
        gw = cfg["services"]["gateway"]
        self.assertTrue(gw.get("read_only"))
        self.assertIn("ALL", [c.upper() for c in gw.get("cap_drop", [])])
        self.assertEqual([c.upper() for c in gw.get("cap_add", [])], ["NET_ADMIN"])
        self.assertTrue(any("no-new-privileges" in s for s in gw.get("security_opt", [])))
        self.assertEqual(gw["environment"]["WF_VPN_BACKEND"], "openvpn")
        self.assertEqual(gw["environment"]["WF_OVPN_PROFILE"], "pqc")
        self.assertEqual(gw["environment"]["WF_ALLOW_LEGACY_CRYPTO"], "0")

        devs = gw.get("devices") or []
        dev_srcs = [d["source"] if isinstance(d, dict) else d.split(":")[0] for d in devs]
        self.assertIn("/dev/net/tun", dev_srcs)

        secret_vols = [v for v in gw.get("volumes", []) if v.get("target") == "/secret"]
        self.assertEqual(len(secret_vols), 1, f"expected exactly one /secret mount, got {secret_vols}")
        self.assertTrue(secret_vols[0]["source"].endswith("/runtime/secret/openvpn"))


@unittest.skipUnless(HAS_DOCKER and HAS_TUN, "requires Docker daemon and /dev/net/tun")
class OpenVPNGatewayContainerTests(unittest.TestCase):
    BASE_IMG = "wallfacer/base:test-ovpn"
    PKI_IMG = "wallfacer/pki:test-ovpn"
    GW_IMG = "wallfacer/gateway-ovpn-test:latest"
    NET_PQC = "wf-ovpn-test-pqc"
    NET_LEG = "wf-ovpn-test-leg"

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="wf_ovpn_test_")
        cls.work = Path(cls._td.name)
        os.chmod(cls.work, 0o755)

        # 1. Build wallfacer/base and wallfacer/pki from repository Dockerfiles.
        for tag, ctx in ((cls.BASE_IMG, INFRA / "base"), (cls.PKI_IMG, INFRA / "pki")):
            args = ["docker", "build", "-q", "-t", tag]
            if tag == cls.PKI_IMG:
                args += ["--build-arg", f"BASE_IMAGE={cls.BASE_IMG}"]
            args.append(str(ctx))
            res = run_cmd(args)
            if res.returncode != 0:
                raise AssertionError(f"failed to build {tag}:\n{res.stdout}\n{res.stderr}")

        # 2. Build a fast gateway test image (no Rust compile) with the exact runtime files.
        gw_ctx = cls.work / "gw_ctx"
        gw_ctx.mkdir()
        for fn in ("gateway-entrypoint.sh", "gateway-openvpn.sh", "openssl-legacy-vpn.cnf"):
            shutil.copy2(GATEWAY_DIR / fn, gw_ctx / fn)
        (gw_ctx / "Dockerfile").write_text(
            f"FROM {cls.BASE_IMG}\n"
            "USER root\n"
            "RUN apt-get update \\\n"
            " && apt-get install -y --no-install-recommends openvpn nftables iproute2 bash procps \\\n"
            " && rm -rf /var/lib/apt/lists/*\n"
            "COPY gateway-entrypoint.sh gateway-openvpn.sh /usr/local/bin/\n"
            "COPY openssl-legacy-vpn.cnf /etc/wallfacer/openssl-legacy-vpn.cnf\n"
            "RUN chmod 0755 /usr/local/bin/gateway-entrypoint.sh /usr/local/bin/gateway-openvpn.sh \\\n"
            " && chmod 0644 /etc/wallfacer/openssl-legacy-vpn.cnf \\\n"
            " && install -d -m 0700 /var/lib/wallfacer\n"
            'ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/gateway-entrypoint.sh"]\n',
            encoding="utf-8",
        )
        res = run_cmd(["docker", "build", "-q", "-t", cls.GW_IMG, str(gw_ctx)])
        if res.returncode != 0:
            raise AssertionError(f"failed to build {cls.GW_IMG}:\n{res.stdout}\n{res.stderr}")

        # 3. Provision PQC PKI, certs (server, client, unauthorized, revoked), CRL,
        #    tls-crypt-v2 keys, signed bundles, AND an isolated classical ECDSA P-384 legacy CA.
        cls._provision_fixtures()

    @classmethod
    def tearDownClass(cls) -> None:
        rm_containers(
            "wf-ovpn-pqc-srv",
            "wf-ovpn-pqc-cli",
            "wf-ovpn-pqc-unauth",
            "wf-ovpn-pqc-revoked",
            "wf-ovpn-leg-srv",
            "wf-ovpn-leg-cli",
        )
        for net in (cls.NET_PQC, cls.NET_LEG):
            run_cmd(["docker", "network", "rm", net])
        for img in (cls.GW_IMG, cls.PKI_IMG, cls.BASE_IMG):
            run_cmd(["docker", "rmi", "-f", img])
        # Root-owned files created by containers inside cls.work must be chowned/removed as root
        run_cmd([
            "docker", "run", "--rm", "--user", "0:0", "--network", "none",
            "-v", f"{cls.work}:/w",
            "--entrypoint", "sh", "debian:trixie-slim",
            "-c", f"chown -R {os.getuid()}:{os.getgid()} /w",
        ])
        chmod_tree(cls.work)
        cls._td.cleanup()

    @classmethod
    def _docker_pki(cls, script: str) -> subprocess.CompletedProcess[str]:
        return run_cmd([
            "docker", "run", "--rm", "--user", "0:0",
            "--network", "none",
            "-v", f"{cls.work}:/w",
            "--entrypoint", "sh",
            cls.PKI_IMG,
            "-eu", "-c", script,
        ])

    @classmethod
    def _docker_gw_sh(cls, script: str) -> subprocess.CompletedProcess[str]:
        return run_cmd([
            "docker", "run", "--rm", "--user", "0:0",
            "--network", "none",
            "-v", f"{cls.work}:/w",
            "--entrypoint", "bash",
            cls.GW_IMG,
            "-euo", "pipefail", "-c", script,
        ])

    @classmethod
    def _provision_fixtures(cls) -> None:
        # PQC PKI via wf-ca + overlay dual-family signing keys
        res = cls._docker_pki(r"""
export WF_PKI=/w/pki
wf-ca init-root "Wallfacer Test SLH Cold Root A"
wf-ca init-tls "Wallfacer Test Enclave Int CA"
wf-ca signing-key overlay

# Verify sign-vpn-csr refuses classical ECDSA and low-rank ML-DSA-44 CSRs
openssl ecparam -name prime256v1 -genkey -noout -out /w/bad-ec.key
openssl req -provider default -new -key /w/bad-ec.key -subj "/CN=bad-ec" -out /w/bad-ec.csr
if wf-ca sign-vpn-csr client /w/bad-ec.csr /w/bad-ec.crt 14 2>/dev/null; then
  echo "FAIL: wf-ca sign-vpn-csr accepted ECDSA" >&2; exit 1
fi
openssl genpkey -provider default -algorithm ML-DSA-44 -out /w/bad-mld44.key
openssl req -provider default -new -key /w/bad-mld44.key -subj "/CN=bad-mld44" -out /w/bad-mld44.csr
if wf-ca sign-vpn-csr server /w/bad-mld44.csr /w/bad-mld44.crt 14 2>/dev/null; then
  echo "FAIL: wf-ca sign-vpn-csr accepted ML-DSA-44" >&2; exit 1
fi

# Issue single-purpose ML-DSA-87 server & client certs
for spec in "server:wf-ovpn-srv" "client:wf-ovpn-cli" "client:wf-ovpn-unauth" "client:wf-ovpn-revoked"; do
  role="${spec%%:*}"; cn="${spec#*:}"
  openssl genpkey -provider default -algorithm ML-DSA-87 -out "/w/${cn}.key"
  openssl req -provider default -new -key "/w/${cn}.key" -subj "/CN=${cn}" -out "/w/${cn}.csr"
  wf-ca sign-vpn-csr "$role" "/w/${cn}.csr" "/w/${cn}.crt" 14
done

# Confirm single-purpose EKU
openssl x509 -provider default -in /w/wf-ovpn-srv.crt -noout -text | grep -q "TLS Web Server Authentication"
if openssl x509 -provider default -in /w/wf-ovpn-srv.crt -noout -text | grep -q "TLS Web Client Authentication"; then
  echo "FAIL: server cert must not carry clientAuth" >&2; exit 1
fi
openssl x509 -provider default -in /w/wf-ovpn-cli.crt -noout -text | grep -q "TLS Web Client Authentication"
if openssl x509 -provider default -in /w/wf-ovpn-cli.crt -noout -text | grep -q "TLS Web Server Authentication"; then
  echo "FAIL: client cert must not carry serverAuth" >&2; exit 1
fi

# Revoke wf-ovpn-revoked and emit CRL
wf-ca revoke /w/wf-ovpn-revoked.crt

# Generate PQC trust mount dir
mkdir -p /w/trust
cp /w/pki/keys/overlay-slh.pub.pem /w/pki/keys/overlay-mldsa.pub.pem /w/trust/

# Generate isolated classical ECDSA P-384 legacy CA + server/client certs
mkdir -p /w/leg-ca/certs
: > /w/leg-ca/index.txt
echo 1000 > /w/leg-ca/serial
echo 1000 > /w/leg-ca/crlnumber
openssl ecparam -name secp384r1 -genkey -noout -out /w/leg-ca/ca.key
openssl req -provider default -x509 -new -key /w/leg-ca/ca.key -subj "/CN=Wallfacer-Legacy-CA" -days 30 \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -out /w/leg-ca/ca.crt
cat > /w/leg-ca/ca.cnf <<'EOF'
[ ca ]
default_ca = leg
[ leg ]
dir              = /w/leg-ca
database         = $dir/index.txt
new_certs_dir    = $dir/certs
certificate      = $dir/ca.crt
private_key      = $dir/ca.key
serial           = $dir/serial
crlnumber        = $dir/crlnumber
default_md       = sha384
default_days     = 14
default_crl_days = 7
policy           = leg_policy
x509_extensions  = leg_leaf
[ leg_policy ]
commonName = supplied
[ leg_leaf ]
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature
extendedKeyUsage       = serverAuth,clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
EOF
for cn in leg-srv leg-cli; do
  openssl ecparam -name secp384r1 -genkey -noout -out "/w/leg-ca/${cn}.key"
  openssl req -provider default -new -key "/w/leg-ca/${cn}.key" -subj "/CN=${cn}" -out "/w/leg-ca/${cn}.csr"
  openssl ca -provider default -batch -config /w/leg-ca/ca.cnf -in "/w/leg-ca/${cn}.csr" -out "/w/leg-ca/${cn}.crt" -notext >/dev/null 2>&1
done
openssl ca -provider default -batch -config /w/leg-ca/ca.cnf -gencrl -out /w/leg-ca/crl.pem >/dev/null 2>&1
chmod -R a+rX /w/pki /w/trust /w/leg-ca
chmod 0644 /w/*.crt /w/*.key
""")
        if res.returncode != 0:
            raise AssertionError(f"PKI provisioning failed:\n{res.stdout}\n{res.stderr}")

        # Generate OpenVPN tls-crypt-v2 & tls-crypt v1 keys inside the gateway image
        tc_res = cls._docker_gw_sh(r"""
mkdir -p /w/sec-pqc-srv /w/sec-pqc-cli /w/sec-pqc-unauth /w/sec-pqc-revoked /w/sec-leg-srv /w/sec-leg-cli
openvpn --genkey tls-crypt-v2-server /w/sec-pqc-srv/tls-crypt-v2.key
openvpn --tls-crypt-v2 /w/sec-pqc-srv/tls-crypt-v2.key --genkey tls-crypt-v2-client /w/sec-pqc-cli/tls-crypt-v2.key
openvpn --tls-crypt-v2 /w/sec-pqc-srv/tls-crypt-v2.key --genkey tls-crypt-v2-client /w/sec-pqc-unauth/tls-crypt-v2.key
openvpn --tls-crypt-v2 /w/sec-pqc-srv/tls-crypt-v2.key --genkey tls-crypt-v2-client /w/sec-pqc-revoked/tls-crypt-v2.key

cp /w/wf-ovpn-srv.crt /w/sec-pqc-srv/server.crt
cp /w/wf-ovpn-srv.key /w/sec-pqc-srv/server.key
cp /w/wf-ovpn-cli.crt /w/sec-pqc-cli/client.crt
cp /w/wf-ovpn-cli.key /w/sec-pqc-cli/client.key
cp /w/wf-ovpn-unauth.crt /w/sec-pqc-unauth/client.crt
cp /w/wf-ovpn-unauth.key /w/sec-pqc-unauth/client.key
cp /w/wf-ovpn-revoked.crt /w/sec-pqc-revoked/client.crt
cp /w/wf-ovpn-revoked.key /w/sec-pqc-revoked/client.key

openvpn --genkey secret /w/sec-leg-srv/tls-crypt.key
cp /w/sec-leg-srv/tls-crypt.key /w/sec-leg-cli/tls-crypt.key
cp /w/leg-ca/leg-srv.crt /w/sec-leg-srv/server.crt
cp /w/leg-ca/leg-srv.key /w/sec-leg-srv/server.key
cp /w/leg-ca/leg-cli.crt /w/sec-leg-cli/client.crt
cp /w/leg-ca/leg-cli.key /w/sec-leg-cli/client.key

for d in /w/sec-pqc-srv /w/sec-pqc-cli /w/sec-pqc-unauth /w/sec-pqc-revoked /w/sec-leg-srv /w/sec-leg-cli; do
  chmod 0600 "$d"/*.key
  chmod 0644 "$d"/*.crt
done

# Emit checksum for paper-qr verification test
env -u OPENSSL_CONF -u OPENSSL_MODULES openssl dgst -provider default -sha3-256 -r /w/sec-pqc-srv/server.key \
  | awk '{print toupper($1)}' > /w/pqc_srv_key.sha3
env -u OPENSSL_CONF -u OPENSSL_MODULES openssl dgst -provider default -sha3-256 -r /w/sec-pqc-srv/tls-crypt-v2.key \
  | awk '{print toupper($1)}' > /w/pqc_srv_tc.sha3
""")
        if tc_res.returncode != 0:
            raise AssertionError(f"OpenVPN keygen failed:\n{tc_res.stdout}\n{tc_res.stderr}")

        # Build & dual-sign bundles (PQC server, PQC client, Legacy server, Legacy client, bad CN, no CRL)
        sign_res = cls._docker_pki(r"""
# PQC server bundle (wf-ovpn-cli + wf-ovpn-revoked allowed in ccd; wf-ovpn-unauth omitted!)
mkdir -p /w/bundle-pqc-srv
echo 2 > /w/bundle-pqc-srv/SERIAL
cat > /w/bundle-pqc-srv/peers.conf <<'EOF'
# cn static-ip
wf-ovpn-cli 10.77.50.10
wf-ovpn-revoked 10.77.50.11
EOF
cp /w/pki/tls/chain.pem /w/bundle-pqc-srv/ca-chain.pem
cp /w/pki/tls/crl.pem /w/bundle-pqc-srv/crl.pem
wf-sign --role bundle /w/bundle-pqc-srv /w/pki/keys/overlay-slh.key /w/pki/keys/overlay-mldsa.key

# PQC client bundle
mkdir -p /w/bundle-pqc-cli
echo 2 > /w/bundle-pqc-cli/SERIAL
echo "wf-ovpn-srv 172.31.88.10:1194" > /w/bundle-pqc-cli/peers.conf
cp /w/pki/tls/chain.pem /w/bundle-pqc-cli/ca-chain.pem
cp /w/pki/tls/crl.pem /w/bundle-pqc-cli/crl.pem
wf-sign --role bundle /w/bundle-pqc-cli /w/pki/keys/overlay-slh.key /w/pki/keys/overlay-mldsa.key

# Bundle missing CRL (for WF_OVPN_REQUIRE_CRL=1 refusal test)
mkdir -p /w/bundle-no-crl
echo 1 > /w/bundle-no-crl/SERIAL
echo "wf-ovpn-cli 10.77.50.10" > /w/bundle-no-crl/peers.conf
cp /w/pki/tls/chain.pem /w/bundle-no-crl/ca-chain.pem
wf-sign --role bundle /w/bundle-no-crl /w/pki/keys/overlay-slh.key /w/pki/keys/overlay-mldsa.key

# Bundle with unsafe path-traversal CN
mkdir -p /w/bundle-bad-cn
echo 1 > /w/bundle-bad-cn/SERIAL
echo "../evil 10.77.50.10" > /w/bundle-bad-cn/peers.conf
cp /w/pki/tls/chain.pem /w/bundle-bad-cn/ca-chain.pem
cp /w/pki/tls/crl.pem /w/bundle-bad-cn/crl.pem
wf-sign --role bundle /w/bundle-bad-cn /w/pki/keys/overlay-slh.key /w/pki/keys/overlay-mldsa.key

# Legacy server bundle (dual-signed by PQC overlay keys!)
mkdir -p /w/bundle-leg-srv
echo 1 > /w/bundle-leg-srv/SERIAL
echo "leg-cli 10.77.51.10" > /w/bundle-leg-srv/peers.conf
cp /w/leg-ca/ca.crt /w/bundle-leg-srv/ca-chain.pem
cp /w/leg-ca/crl.pem /w/bundle-leg-srv/crl.pem
wf-sign --role bundle /w/bundle-leg-srv /w/pki/keys/overlay-slh.key /w/pki/keys/overlay-mldsa.key

# Legacy client bundle (dual-signed by PQC overlay keys!)
mkdir -p /w/bundle-leg-cli
echo 1 > /w/bundle-leg-cli/SERIAL
echo "leg-srv 172.31.89.10:443" > /w/bundle-leg-cli/peers.conf
cp /w/leg-ca/ca.crt /w/bundle-leg-cli/ca-chain.pem
cp /w/leg-ca/crl.pem /w/bundle-leg-cli/crl.pem
wf-sign --role bundle /w/bundle-leg-cli /w/pki/keys/overlay-slh.key /w/pki/keys/overlay-mldsa.key

chmod -R a+rX /w/bundle-*
""")
        if sign_res.returncode != 0:
            raise AssertionError(f"Bundle signing failed:\n{sign_res.stdout}\n{sign_res.stderr}")

        # Prepare secret dir copies for negative guard tests
        neg_res = cls._docker_gw_sh(r"""
cp -a /w/sec-pqc-srv /w/sec-bad-mode
chmod 0644 /w/sec-bad-mode/server.key

cp -a /w/sec-pqc-srv /w/sec-bad-tc-dir
cp /w/sec-pqc-cli/tls-crypt-v2.key /w/sec-bad-tc-dir/tls-crypt-v2.key
chmod 0600 /w/sec-bad-tc-dir/tls-crypt-v2.key

mkdir -p /w/state-rollback
echo 5 > /w/state-rollback/serial
""")
        if neg_res.returncode != 0:
            raise AssertionError(f"Negative fixture setup failed:\n{neg_res.stdout}\n{neg_res.stderr}")

    def _run_guard_expect_fail(
        self,
        bundle_dir: str,
        secret_dir: str,
        extra_env: dict[str, str],
        expected_substr: str,
        state_dir: str | None = None,
    ) -> None:
        name = "wf-ovpn-guard-test"
        rm_containers(name)
        cmd = [
            "docker", "run", "--name", name,
            "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
            "--security-opt", "no-new-privileges:true",
            "--device", "/dev/net/tun:/dev/net/tun",
            "--tmpfs", "/tmp:size=16m", "--tmpfs", "/run:size=8m",
            "-e", "WF_PUBLIC_IF=eth0",
            "-e", "WF_VPN_BACKEND=openvpn",
            "-v", f"{self.work / bundle_dir}:/bundle:ro",
            "-v", f"{self.work / 'trust'}:/trust:ro",
            "-v", f"{self.work / secret_dir}:/secret:ro",
        ]
        if state_dir:
            cmd += ["-v", f"{self.work / state_dir}:/var/lib/wallfacer"]
        else:
            cmd += ["--tmpfs", "/var/lib/wallfacer:size=1m"]
        for k, v in extra_env.items():
            cmd += ["-e", f"{k}={v}"]
        cmd.append(self.GW_IMG)
        try:
            res = run_cmd(cmd)
            combined = (res.stdout or "") + (res.stderr or "")
            self.assertNotEqual(res.returncode, 0, f"expected refusal ({expected_substr}), got exit 0:\n{combined}")
            self.assertIn(expected_substr, combined, f"missing '{expected_substr}' in output:\n{combined}")
        finally:
            rm_containers(name)

    def test_fail_closed_guards(self) -> None:
        # 1. Invalid WF_VPN_BACKEND
        self._run_guard_expect_fail(
            "bundle-pqc-srv", "sec-pqc-srv",
            {"WF_VPN_BACKEND": "pptp"},
            "unsupported WF_VPN_BACKEND",
        )
        # 2. legacy-compat without WF_ALLOW_LEGACY_CRYPTO=1
        self._run_guard_expect_fail(
            "bundle-leg-srv", "sec-leg-srv",
            {"WF_OVPN_PROFILE": "legacy-compat", "WF_OVPN_TLS_CRYPT_MODE": "v1"},
            "WF_ALLOW_LEGACY_CRYPTO=1",
        )
        # 3. Classical ECDSA cert under pqc profile
        self._run_guard_expect_fail(
            "bundle-leg-srv", "sec-leg-srv",
            {"WF_OVPN_PROFILE": "pqc", "WF_OVPN_TLS_CRYPT_MODE": "v1"},
            "pqc profile refused",
        )
        # 4. Rollback guard (state serial=5 > bundle serial=2)
        self._run_guard_expect_fail(
            "bundle-pqc-srv", "sec-pqc-srv",
            {},
            "rollback refused",
            state_dir="state-rollback",
        )
        # 5. Unsafe mode 0644 on private key
        self._run_guard_expect_fail(
            "bundle-pqc-srv", "sec-bad-mode",
            {},
            "unsafe mode 644",
        )
        # 6. SHA3-256 mismatch under paper-qr pin
        self._run_guard_expect_fail(
            "bundle-pqc-srv", "sec-pqc-srv",
            {"WF_KEY_RELAY": "paper-qr", "WF_OVPN_KEY_SHA3_256": "0" * 64},
            "SHA3-256 mismatch",
        )
        # 7. Missing CRL when WF_OVPN_REQUIRE_CRL=1
        self._run_guard_expect_fail(
            "bundle-no-crl", "sec-pqc-srv",
            {"WF_OVPN_REQUIRE_CRL": "1"},
            "CRL /bundle/crl.pem missing",
        )
        # 8. Unsafe peer CN (../evil) in peers.conf
        self._run_guard_expect_fail(
            "bundle-bad-cn", "sec-pqc-srv",
            {},
            "bad peer CN",
        )
        # 9. Wrong tls-crypt-v2 key direction (client key given to server)
        self._run_guard_expect_fail(
            "bundle-pqc-srv", "sec-bad-tc-dir",
            {},
            "missing expected header",
        )

    def test_e2e_pqc_udp_tunnel_ccd_and_crl(self) -> None:
        rm_containers("wf-ovpn-pqc-srv", "wf-ovpn-pqc-cli", "wf-ovpn-pqc-unauth", "wf-ovpn-pqc-revoked")
        run_cmd(["docker", "network", "rm", self.NET_PQC])
        net = run_cmd(["docker", "network", "create", "--subnet", "172.31.88.0/24", self.NET_PQC])
        self.assertEqual(net.returncode, 0, net.stderr)

        srv_key_pin = (self.work / "pqc_srv_key.sha3").read_text().strip()
        srv_tc_pin = (self.work / "pqc_srv_tc.sha3").read_text().strip()

        try:
            # Start hardened PQC OpenVPN server
            r = run_cmd([
                "docker", "run", "-d", "--name", "wf-ovpn-pqc-srv",
                "--network", self.NET_PQC, "--ip", "172.31.88.10",
                "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                "--security-opt", "no-new-privileges:true",
                "--device", "/dev/net/tun:/dev/net/tun",
                "--tmpfs", "/tmp:size=16m", "--tmpfs", "/run:size=8m", "--tmpfs", "/var/lib/wallfacer:size=1m",
                "-e", "WF_PUBLIC_IF=eth0",
                "-e", "WF_VPN_BACKEND=openvpn",
                "-e", "WF_OVPN_ROLE=server",
                "-e", "WF_OVPN_PROFILE=pqc",
                "-e", "WF_OVPN_PROTO=udp",
                "-e", "WF_OVPN_PORT=1194",
                "-e", "WF_OVPN_ADDR=10.77.50.1/24",
                "-e", "WF_OVPN_TLS_CRYPT_MODE=v2",
                "-e", "WF_KEY_RELAY=paper-qr",
                "-e", f"WF_OVPN_KEY_SHA3_256={srv_key_pin}",
                "-e", f"WF_OVPN_TLS_CRYPT_SHA3_256={srv_tc_pin}",
                "-e", "WF_POLL=1",
                "-v", f"{self.work / 'bundle-pqc-srv'}:/bundle:ro",
                "-v", f"{self.work / 'trust'}:/trust:ro",
                "-v", f"{self.work / 'sec-pqc-srv'}:/secret:ro",
                self.GW_IMG,
            ])
            self.assertEqual(r.returncode, 0, r.stderr)
            srv_logs = wait_for_log("wf-ovpn-pqc-srv", "holddown OFF", timeout_s=20)
            self.assertIn("holddown OFF", srv_logs, f"server failed to release holddown:\n{srv_logs}")
            self.assertIn("backend=openvpn role=server profile=pqc proto=udp port=1194 tls_crypt=v2", srv_logs)

            # Verify Dark Perimeter nftables rules on server (default-drop, only UDP 1194 open)
            nft = run_cmd(["docker", "exec", "wf-ovpn-pqc-srv", "nft", "list", "table", "inet", "wallfacer"])
            self.assertEqual(nft.returncode, 0, nft.stderr)
            self.assertIn("policy drop;", nft.stdout)
            self.assertIn("udp dport 1194 accept", nft.stdout)

            # Start hardened authorized PQC OpenVPN client
            rc = run_cmd([
                "docker", "run", "-d", "--name", "wf-ovpn-pqc-cli",
                "--network", self.NET_PQC, "--ip", "172.31.88.20",
                "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                "--security-opt", "no-new-privileges:true",
                "--device", "/dev/net/tun:/dev/net/tun",
                "--tmpfs", "/tmp:size=16m", "--tmpfs", "/run:size=8m", "--tmpfs", "/var/lib/wallfacer:size=1m",
                "-e", "WF_PUBLIC_IF=eth0",
                "-e", "WF_VPN_BACKEND=openvpn",
                "-e", "WF_OVPN_ROLE=client",
                "-e", "WF_OVPN_PROFILE=pqc",
                "-e", "WF_OVPN_PROTO=udp",
                "-e", "WF_OVPN_PORT=1194",
                "-e", "WF_OVPN_TLS_CRYPT_MODE=v2",
                "-e", "WF_POLL=1",
                "-v", f"{self.work / 'bundle-pqc-cli'}:/bundle:ro",
                "-v", f"{self.work / 'trust'}:/trust:ro",
                "-v", f"{self.work / 'sec-pqc-cli'}:/secret:ro",
                self.GW_IMG,
            ])
            self.assertEqual(rc.returncode, 0, rc.stderr)
            cli_logs = wait_for_log("wf-ovpn-pqc-cli", "holddown OFF", timeout_s=25)
            self.assertIn("holddown OFF", cli_logs, f"client failed to establish PQC tunnel:\n{cli_logs}")
            self.assertIn("SecP384r1MLKEM1024", wait_for_log("wf-ovpn-pqc-srv", "SecP384r1MLKEM1024", timeout_s=5))
            srv_logs = (run_cmd(["docker", "logs", "wf-ovpn-pqc-srv"]).stdout or "")
            self.assertIn("ML-DSA-87", srv_logs)
            self.assertIn("id-slh-dsa-sha2-256s", srv_logs)

            # Live TCP echo test across the encrypted PQC tunnel (10.77.50.10 -> 10.77.50.1:9443)
            tcp_srv = subprocess.Popen([
                "docker", "run", "--rm", "--name", "wf-ovpn-pqc-tcp-srv",
                "--network", "container:wf-ovpn-pqc-srv",
                "debian:trixie-slim", "sh", "-c",
                "exec 2>/dev/null; apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends python3 >/dev/null && "
                "python3 -c \"import socket; s=socket.socket(); s.setsockopt(1,2,1); s.bind(('10.77.50.1',9443)); s.listen(1); c,_=s.accept(); c.sendall(b'WF-PQC-TUNNEL-OK'); c.close()\"",
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            # Wait briefly until listening inside server netns (actually better: verify IP + ping or use python3 from host? No, wait with retry loop)
            data = b""
            for _ in range(25):
                cli_chk = run_cmd([
                    "docker", "exec", "wf-ovpn-pqc-cli",
                    "bash", "-c", "timeout 2 bash -c 'cat < /dev/tcp/10.77.50.1/9443' 2>/dev/null",
                ])
                if cli_chk.returncode == 0 and "WF-PQC-TUNNEL-OK" in cli_chk.stdout:
                    data = cli_chk.stdout.encode()
                    break
                time.sleep(1)
            tcp_srv.terminate()
            rm_containers("wf-ovpn-pqc-tcp-srv")
            self.assertEqual(data, b"WF-PQC-TUNNEL-OK", "failed to pass live TCP payload over PQC OpenVPN tunnel")

            # Unauthorized client (valid CA cert, absent from signed peers.conf) must be refused by ccd-exclusive
            ru = run_cmd([
                "docker", "run", "-d", "--name", "wf-ovpn-pqc-unauth",
                "--network", self.NET_PQC, "--ip", "172.31.88.21",
                "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                "--security-opt", "no-new-privileges:true",
                "--device", "/dev/net/tun:/dev/net/tun",
                "--tmpfs", "/tmp:size=16m", "--tmpfs", "/run:size=8m", "--tmpfs", "/var/lib/wallfacer:size=1m",
                "-e", "WF_PUBLIC_IF=eth0",
                "-e", "WF_VPN_BACKEND=openvpn",
                "-e", "WF_OVPN_ROLE=client",
                "-e", "WF_OVPN_PROFILE=pqc",
                "-e", "WF_POLL=1",
                "-v", f"{self.work / 'bundle-pqc-cli'}:/bundle:ro",
                "-v", f"{self.work / 'trust'}:/trust:ro",
                "-v", f"{self.work / 'sec-pqc-unauth'}:/secret:ro",
                self.GW_IMG,
            ])
            self.assertEqual(ru.returncode, 0, ru.stderr)
            unauth_logs = wait_for_log("wf-ovpn-pqc-srv", "wf-ovpn-unauth", timeout_s=15)
            self.assertTrue(
                "wf-ovpn-unauth" in unauth_logs and ("cannot authenticate" in unauth_logs or "AUTH_FAILED" in unauth_logs or "CCD" in unauth_logs or "REJECT" in unauth_logs or "not found" in unauth_logs),
                f"expected ccd-exclusive rejection for wf-ovpn-unauth:\n{unauth_logs}",
            )
            unauth_cli_logs = run_cmd(["docker", "logs", "wf-ovpn-pqc-unauth"]).stdout or ""
            self.assertNotIn("holddown OFF", unauth_cli_logs)

            # Revoked client (in crl.pem) must be refused by crl-verify
            rr = run_cmd([
                "docker", "run", "-d", "--name", "wf-ovpn-pqc-revoked",
                "--network", self.NET_PQC, "--ip", "172.31.88.22",
                "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                "--security-opt", "no-new-privileges:true",
                "--device", "/dev/net/tun:/dev/net/tun",
                "--tmpfs", "/tmp:size=16m", "--tmpfs", "/run:size=8m", "--tmpfs", "/var/lib/wallfacer:size=1m",
                "-e", "WF_PUBLIC_IF=eth0",
                "-e", "WF_VPN_BACKEND=openvpn",
                "-e", "WF_OVPN_ROLE=client",
                "-e", "WF_OVPN_PROFILE=pqc",
                "-e", "WF_POLL=1",
                "-v", f"{self.work / 'bundle-pqc-cli'}:/bundle:ro",
                "-v", f"{self.work / 'trust'}:/trust:ro",
                "-v", f"{self.work / 'sec-pqc-revoked'}:/secret:ro",
                self.GW_IMG,
            ])
            self.assertEqual(rr.returncode, 0, rr.stderr)
            rev_logs = wait_for_log("wf-ovpn-pqc-srv", "revoked", timeout_s=15)
            self.assertIn("revoked", rev_logs.lower(), f"expected CRL revocation rejection:\n{rev_logs}")
            rev_cli_logs = run_cmd(["docker", "logs", "wf-ovpn-pqc-revoked"]).stdout or ""
            self.assertNotIn("holddown OFF", rev_cli_logs)
        finally:
            rm_containers(
                "wf-ovpn-pqc-tcp-srv",
                "wf-ovpn-pqc-revoked",
                "wf-ovpn-pqc-unauth",
                "wf-ovpn-pqc-cli",
                "wf-ovpn-pqc-srv",
            )
            run_cmd(["docker", "network", "rm", self.NET_PQC])

    def test_e2e_legacy_compat_tcp_443_tls12(self) -> None:
        rm_containers("wf-ovpn-leg-srv", "wf-ovpn-leg-cli", "wf-ovpn-leg-tcp-srv")
        run_cmd(["docker", "network", "rm", self.NET_LEG])
        net = run_cmd(["docker", "network", "create", "--subnet", "172.31.89.0/24", self.NET_LEG])
        self.assertEqual(net.returncode, 0, net.stderr)

        try:
            r = run_cmd([
                "docker", "run", "-d", "--name", "wf-ovpn-leg-srv",
                "--network", self.NET_LEG, "--ip", "172.31.89.10",
                "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                "--security-opt", "no-new-privileges:true",
                "--device", "/dev/net/tun:/dev/net/tun",
                "--tmpfs", "/tmp:size=16m", "--tmpfs", "/run:size=8m", "--tmpfs", "/var/lib/wallfacer:size=1m",
                "-e", "WF_PUBLIC_IF=eth0",
                "-e", "WF_VPN_BACKEND=openvpn",
                "-e", "WF_OVPN_ROLE=server",
                "-e", "WF_OVPN_PROFILE=legacy-compat",
                "-e", "WF_ALLOW_LEGACY_CRYPTO=1",
                "-e", "WF_OVPN_PROTO=tcp",
                "-e", "WF_OVPN_PORT=443",
                "-e", "WF_OVPN_ADDR=10.77.51.1/24",
                "-e", "WF_OVPN_TLS_CRYPT_MODE=v1",
                "-e", "WF_POLL=1",
                "-v", f"{self.work / 'bundle-leg-srv'}:/bundle:ro",
                "-v", f"{self.work / 'trust'}:/trust:ro",
                "-v", f"{self.work / 'sec-leg-srv'}:/secret:ro",
                self.GW_IMG,
            ])
            self.assertEqual(r.returncode, 0, r.stderr)
            srv_logs = wait_for_log("wf-ovpn-leg-srv", "holddown OFF", timeout_s=20)
            self.assertIn("holddown OFF", srv_logs, f"legacy-compat server failed:\n{srv_logs}")
            self.assertIn("WARNING legacy-compat profile active", srv_logs)
            self.assertIn("proto=tcp port=443 tls_crypt=v1", srv_logs)

            nft = run_cmd(["docker", "exec", "wf-ovpn-leg-srv", "nft", "list", "table", "inet", "wallfacer"])
            self.assertEqual(nft.returncode, 0, nft.stderr)
            self.assertIn("policy drop;", nft.stdout)
            self.assertIn("tcp dport 443 accept", nft.stdout)

            # Simulate a legacy OpenVPN client forced to TLS 1.2 (no PQC / no TLS 1.3) over TCP/443 + tls-crypt v1
            cli_conf = self.work / "legacy_client_tls12.ovpn"
            cli_conf.write_text(
                "client\n"
                "nobind\n"
                "proto tcp4-client\n"
                "remote 172.31.89.10 443\n"
                "dev wfovpn0\n"
                "dev-type tun\n"
                "topology subnet\n"
                "ca /bundle/ca-chain.pem\n"
                "cert /secret/client.crt\n"
                "key /secret/client.key\n"
                "tls-crypt /secret/tls-crypt.key\n"
                "remote-cert-tls server\n"
                "verify-x509-name leg-srv name\n"
                "tls-version-min 1.2\n"
                "tls-version-max 1.2\n"
                "tls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384\n"
                "data-ciphers AES-256-GCM\n"
                "script-security 1\n"
                "verb 3\n",
                encoding="utf-8",
            )
            rc = run_cmd([
                "docker", "run", "-d", "--name", "wf-ovpn-leg-cli",
                "--network", self.NET_LEG, "--ip", "172.31.89.20",
                "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                "--security-opt", "no-new-privileges:true",
                "--device", "/dev/net/tun:/dev/net/tun",
                "--tmpfs", "/tmp:size=16m", "--tmpfs", "/run:size=8m",
                "-e", "OPENSSL_CONF=/etc/wallfacer/openssl-legacy-vpn.cnf",
                "-v", f"{self.work / 'bundle-leg-cli'}:/bundle:ro",
                "-v", f"{self.work / 'sec-leg-cli'}:/secret:ro",
                "-v", f"{cli_conf}:/etc/client.ovpn:ro",
                "--entrypoint", "openvpn",
                self.GW_IMG,
                "--config", "/etc/client.ovpn",
            ])
            self.assertEqual(rc.returncode, 0, rc.stderr)
            cli_logs = wait_for_log("wf-ovpn-leg-cli", "Initialization Sequence Completed", timeout_s=20)
            self.assertIn("Initialization Sequence Completed", cli_logs, f"legacy TLS 1.2 client failed:\n{cli_logs}")
            self.assertIn("TLSv1.2", cli_logs)

            # Live TCP echo test across the legacy TCP/443 tunnel
            tcp_srv = subprocess.Popen([
                "docker", "run", "--rm", "--name", "wf-ovpn-leg-tcp-srv",
                "--network", "container:wf-ovpn-leg-srv",
                "debian:trixie-slim", "sh", "-c",
                "exec 2>/dev/null; apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends python3 >/dev/null && "
                "python3 -c \"import socket; s=socket.socket(); s.setsockopt(1,2,1); s.bind(('10.77.51.1',9444)); s.listen(1); c,_=s.accept(); c.sendall(b'WF-LEGACY-TUNNEL-OK'); c.close()\"",
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            data = b""
            for _ in range(25):
                cli_chk = run_cmd([
                    "docker", "exec", "wf-ovpn-leg-cli",
                    "bash", "-c", "timeout 2 bash -c 'cat < /dev/tcp/10.77.51.1/9444' 2>/dev/null",
                ])
                if cli_chk.returncode == 0 and "WF-LEGACY-TUNNEL-OK" in cli_chk.stdout:
                    data = cli_chk.stdout.encode()
                    break
                time.sleep(1)
            tcp_srv.terminate()
            rm_containers("wf-ovpn-leg-tcp-srv")
            self.assertEqual(data, b"WF-LEGACY-TUNNEL-OK", "failed to pass live TCP payload over legacy-compat OpenVPN tunnel")
        finally:
            rm_containers("wf-ovpn-leg-tcp-srv", "wf-ovpn-leg-cli", "wf-ovpn-leg-srv")
            run_cmd(["docker", "network", "rm", self.NET_LEG])


if __name__ == "__main__":
    unittest.main()
