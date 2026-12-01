#!/bin/sh
# Re-check the baked Merlin checkpoint against its pinned SHA-256 on every start (GATE-02),
# enforce enclave TLS policy, optionally verify signed policy.json (--role config), then run gatekeeper.
set -eu

if command -v wf-tls-policy >/dev/null 2>&1; then
    eval "$(wf-tls-policy --env)"
fi

POLICY_FILE=${WF_POLICY:-/etc/wallfacer/policy.json}
if [ "${WF_VERIFY_CONFIG:-0}" = "1" ] || [ -f "${POLICY_FILE}.wfsig2" ]; then
    wf-verify --role config --policy "${WF_VERIFY_POLICY:-dual-and}" \
        --slh-pub "${WF_CONFIG_SLH_PUB:-/trust/artifact-slh.pub.pem}" \
        --mldsa-pub "${WF_CONFIG_MLDSA_PUB:-/trust/artifact-mldsa.pub.pem}" \
        "$POLICY_FILE" || { echo "gatekeeper: policy.json signature verification failed, refusing to start" >&2; exit 1; }
fi

cd "$WF_MERLIN_DIR"
sha256sum --strict --quiet -c EXPECTED.sha256 \
    || { echo "gatekeeper: Merlin checkpoint hash mismatch, refusing to start" >&2; exit 1; }
cd /opt/gatekeeper
exec python3 -s gatekeeper.py

