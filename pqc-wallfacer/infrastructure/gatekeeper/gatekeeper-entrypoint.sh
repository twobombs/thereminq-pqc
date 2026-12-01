#!/bin/sh
# Fail-closed gatekeeper startup (GATE-02, GATE-04, Rev 2):
#   1. Enforce enclave TLS policy via wf-tls-policy.
#   2. Unconditionally verify policy.json against its dual-family .wfsig2 signature (--role config)
#      using pinned /trust/artifact-{slh,mldsa}.pub.pem anchors; deleting policy.json.wfsig2 fails closed.
#   3. Re-check the baked Merlin checkpoint against its pinned SHA-256 on every start.
set -eu

if command -v wf-tls-policy >/dev/null 2>&1; then
    eval "$(wf-tls-policy --env)"
fi

POLICY_FILE=${WF_POLICY:-/etc/wallfacer/policy.json}
POLICY_SIG=${WF_POLICY_SIG:-${POLICY_FILE}.wfsig2}
WF_VERIFY_POLICY=${WF_VERIFY_POLICY:-dual-and}
WF_CONFIG_SLH_PUB=${WF_CONFIG_SLH_PUB:-/trust/artifact-slh.pub.pem}
WF_CONFIG_MLDSA_PUB=${WF_CONFIG_MLDSA_PUB:-/trust/artifact-mldsa.pub.pem}

[ -f "$POLICY_FILE" ] || {
    echo "gatekeeper: REFUSED: policy file $POLICY_FILE missing" >&2
    exit 1
}
[ -f "$POLICY_SIG" ] || {
    echo "gatekeeper: REFUSED: missing signature $POLICY_SIG for $POLICY_FILE (unsigned policy.json is not accepted)" >&2
    exit 1
}

wf-verify --role config --policy "$WF_VERIFY_POLICY" \
    --sig "$POLICY_SIG" \
    --slh-pub "$WF_CONFIG_SLH_PUB" \
    --mldsa-pub "$WF_CONFIG_MLDSA_PUB" \
    "$POLICY_FILE" || {
        echo "gatekeeper: REFUSED: policy.json signature verification failed" >&2
        exit 1
    }

cd "$WF_MERLIN_DIR"
sha256sum --strict --quiet -c EXPECTED.sha256 \
    || { echo "gatekeeper: REFUSED: Merlin checkpoint hash mismatch" >&2; exit 1; }
cd /opt/gatekeeper
exec python3 -s gatekeeper.py
