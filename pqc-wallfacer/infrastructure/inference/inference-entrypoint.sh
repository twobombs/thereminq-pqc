#!/bin/sh
# Fail-closed dual-family model loader (PRV-05, CMP-02, WF-02, Rev 2 Phase 2).
#
# WF_MODEL_DIR (read-only mount) MUST be a wf-sign v2 signed directory holding:
#   one .gguf file, model.meta, optionally chat_template.jinja, and MANIFEST.wfsig2.
# Per-file sidecar signatures (<model>.gguf.wfsig2) are intentionally refused so that
# model.meta, chat_template.jinja, and the exact directory file set are cryptographically
# bound together with the GGUF weights under one dual-family manifest.
#
# Pinned read-only trust anchors:
#   /trust/artifact-slh.pub.pem   (SLH-DSA-SHA2-256s, FIPS 205)
#   /trust/artifact-mldsa.pub.pem (ML-DSA-87, FIPS 204)
set -eu

if command -v wf-tls-policy >/dev/null 2>&1; then
    eval "$(wf-tls-policy --env)"
fi

WF_MODEL_DIR=${WF_MODEL_DIR:-/models/current}
WF_ARTIFACT_SLH_PUB=${WF_ARTIFACT_SLH_PUB:-/trust/artifact-slh.pub.pem}
WF_ARTIFACT_MLDSA_PUB=${WF_ARTIFACT_MLDSA_PUB:-/trust/artifact-mldsa.pub.pem}
WF_VERIFY_POLICY=${WF_VERIFY_POLICY:-dual-and}
WF_PORT=${WF_PORT:-8080}
WF_CTX=${WF_CTX:-8192}
WF_GPU_LAYERS=${WF_GPU_LAYERS:-999}       # CMP-09: keep weights VRAM-resident

[ -d "$WF_MODEL_DIR" ] || { echo "inference: model directory $WF_MODEL_DIR missing" >&2; exit 1; }
[ -f "$WF_MODEL_DIR/MANIFEST.wfsig2" ] || {
    echo "inference: REFUSED $WF_MODEL_DIR: missing directory manifest MANIFEST.wfsig2 (per-file sidecar .wfsig2 is not accepted)" >&2
    exit 1
}

t0=$(date +%s%3N 2>/dev/null || date +%s)
wf-verify --role gguf --policy "$WF_VERIFY_POLICY" \
    --slh-pub "$WF_ARTIFACT_SLH_PUB" --mldsa-pub "$WF_ARTIFACT_MLDSA_PUB" \
    "$WF_MODEL_DIR" || { echo "inference: model refused" >&2; exit 1; }
t1=$(date +%s%3N 2>/dev/null || date +%s)
elapsed_ms=$((t1 - t0))

[ -f "$WF_MODEL_DIR/model.meta" ] || { echo "inference: model.meta missing (WF-01)" >&2; exit 1; }
n=$(find "$WF_MODEL_DIR" -maxdepth 1 -name '*.gguf' | wc -l | tr -d '[:space:]')
[ "$n" -eq 1 ] || { echo "inference: expected exactly one .gguf, found $n" >&2; exit 1; }
MODEL=$(find "$WF_MODEL_DIR" -maxdepth 1 -name '*.gguf')

set -- --model "$MODEL" --host 0.0.0.0 --port "$WF_PORT" \
       --ctx-size "$WF_CTX" --n-gpu-layers "$WF_GPU_LAYERS"
if [ -f "$WF_MODEL_DIR/chat_template.jinja" ]; then
    set -- "$@" --jinja --chat-template-file "$WF_MODEL_DIR/chat_template.jinja"
fi

echo "inference: verified in ${elapsed_ms}ms (policy=$WF_VERIFY_POLICY); serving $(basename "$MODEL") ($(grep -E '^name=' "$WF_MODEL_DIR/model.meta" | cut -d= -f2-))"
exec llama-server "$@" ${WF_EXTRA_ARGS:-}
