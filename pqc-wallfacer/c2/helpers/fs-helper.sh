#!/bin/sh
# Fixed root helper for file operations under /d (infrastructure/runtime-demo).
# Invoked via wallfacer/base with --user 0 --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE
# and --network none --read-only. Strictly validates all arguments; never prints private key bytes.
set -eu

DEMO="/d"
HELPERS="/h"

die() {
    echo "fs-helper: $*" >&2
    exit 1
}

check_node() {
    case "$1" in
        node-a|node-b) ;;
        *) die "invalid node '$1' (expected node-a or node-b)" ;;
    esac
}

check_serial() {
    case "$1" in
        ''|*[!0-9]*) die "invalid serial '$1' (expected non-negative integer)" ;;
    esac
}

cmd_mkdirs() {
    # Note (Finding 1): Do NOT pre-create secret/<node>/rosenpass or pub/<node>;
    # Rosenpass v0.2.2 `rp genkey` and `rp pubkey` refuse existing directories.
    # Note (Finding 2): keyroll/relay is owned 0:0 mode 700 for root-run wf-keyroll
    # (which has --cap-drop ALL and therefore no CAP_DAC_OVERRIDE).
    # Note (Finding 7 & Item b): inbox/ and c2/ are created by the host user before mkdirs; never chown them to root.
    mkdir -p \
        "$DEMO/pki" \
        "$DEMO/trust" \
        "$DEMO/secret/node-a" \
        "$DEMO/secret/node-b/original" \
        "$DEMO/pub" \
        "$DEMO/sign/node-a/bundle" \
        "$DEMO/sign/node-b/bundle" \
        "$DEMO/keyroll" \
        "$DEMO/keyroll/relay" \
        "$DEMO/models/current" \
        "$DEMO/policy" \
        "$DEMO/tamper"

    chown 10001:10001 "$DEMO/pki"
    chmod 0700 "$DEMO/pki"

    chown 10001:10001 \
        "$DEMO/keyroll" \
        "$DEMO/models" \
        "$DEMO/models/current" \
        "$DEMO/policy" \
        "$DEMO/sign" \
        "$DEMO/sign/node-a" \
        "$DEMO/sign/node-a/bundle" \
        "$DEMO/sign/node-b" \
        "$DEMO/sign/node-b/bundle" \
        "$DEMO/tamper"
    chmod 0755 \
        "$DEMO/trust" \
        "$DEMO/pub" \
        "$DEMO/keyroll" \
        "$DEMO/models" \
        "$DEMO/models/current" \
        "$DEMO/policy" \
        "$DEMO/sign" \
        "$DEMO/sign/node-a" \
        "$DEMO/sign/node-a/bundle" \
        "$DEMO/sign/node-b" \
        "$DEMO/sign/node-b/bundle" \
        "$DEMO/tamper"

    chown 0:0 "$DEMO/keyroll/relay" "$DEMO/pub"
    chmod 0700 "$DEMO/keyroll/relay"

    chown -R 0:0 "$DEMO/secret"
    chmod 0700 \
        "$DEMO/secret" \
        "$DEMO/secret/node-a" \
        "$DEMO/secret/node-b" \
        "$DEMO/secret/node-b/original"
    echo "fs-helper: directory tree initialized"
}

cmd_stat_pki() {
    stat -c '%u %a' "$DEMO/pki"
}

cmd_publish_trust() {
    mkdir -p "$DEMO/trust"
    for f in artifact-slh.pub.pem artifact-mldsa.pub.pem overlay-slh.pub.pem overlay-mldsa.pub.pem; do
        [ -f "$DEMO/pki/keys/$f" ] || die "missing $DEMO/pki/keys/$f"
        cp "$DEMO/pki/keys/$f" "$DEMO/trust/$f"
        chown 0:0 "$DEMO/trust/$f"
        chmod 0644 "$DEMO/trust/$f"
    done
    echo "fs-helper: published 4 trust anchors to $DEMO/trust"
}

cmd_read_ceremony() {
    # Ceremony JSON holds only public key fingerprints and KIDs, never private keys.
    pdf="$DEMO/keyroll/ceremony.pdf"
    log="$DEMO/keyroll/ceremony.json"
    [ -s "$pdf" ] || die "missing or empty $pdf"
    [ -s "$log" ] || die "missing or empty $log"
    cat "$log"
}

cmd_stat_relay_pdf() {
    pdf="$DEMO/keyroll/relay/node-b-pqsk.pdf"
    [ -f "$pdf" ] || die "missing $pdf"
    stat -c '%s %u %a' "$pdf"
}

cmd_clean_node_keys() {
    node=${1:?node required}
    check_node "$node"
    rm -rf "$DEMO/secret/$node/rosenpass" "$DEMO/pub/$node"
    echo "fs-helper: cleaned partial key dirs for $node"
}

cmd_stat_node_keys() {
    node=${1:?node required}
    check_node "$node"
    pqsk="$DEMO/secret/$node/rosenpass/pqsk"
    pqpk="$DEMO/pub/$node/pqpk"
    [ -f "$pqsk" ] || die "missing $pqsk"
    [ -f "$pqpk" ] || die "missing $pqpk"
    printf 'pqsk %s\n' "$(stat -c '%s %u %a' "$pqsk")"
    printf 'pqpk %s\n' "$(stat -c '%s %u %a' "$pqpk")"
}

cmd_hash_pqsk() {
    node=${1:?node required}
    check_node "$node"
    which_dir=${2:-rosenpass}
    case "$which_dir" in
        rosenpass|original) ;;
        *) die "invalid pqsk location '$which_dir'" ;;
    esac
    pqsk="$DEMO/secret/$node/$which_dir/pqsk"
    [ -f "$pqsk" ] || die "missing $pqsk"
    env -u OPENSSL_CONF -u OPENSSL_MODULES openssl dgst -provider default -sha3-256 -r "$pqsk" \
        | awk '{print toupper($1)}'
}

cmd_stash_pqsk() {
    node=${1:?node required}
    check_node "$node"
    src="$DEMO/secret/$node/rosenpass/pqsk"
    dst="$DEMO/secret/$node/original/pqsk"
    [ -f "$src" ] || die "missing $src"
    mkdir -p "$DEMO/secret/$node/original"
    mv "$src" "$dst"
    chown 0:0 "$dst"
    chmod 0600 "$dst"
    echo "fs-helper: stashed $node pqsk to original/"
}

cmd_check_pqsk_absent() {
    node=${1:?node required}
    check_node "$node"
    cur="$DEMO/secret/$node/rosenpass/pqsk"
    orig="$DEMO/secret/$node/original/pqsk"
    if [ ! -e "$cur" ]; then
        echo "fs-helper: $node pqsk absent"
        return 0
    fi
    if [ -f "$orig" ] && cmp -s "$cur" "$orig"; then
        echo "fs-helper: $node original pqsk already stashed and matches decoded key"
        return 0
    fi
    die "$node pqsk still exists in rosenpass/ without matching original/"
}

cmd_verify_decoded_pqsk() {
    node=${1:?node required}
    check_node "$node"
    cur="$DEMO/secret/$node/rosenpass/pqsk"
    orig="$DEMO/secret/$node/original/pqsk"
    chk="$DEMO/secret/$node/rosenpass/pqsk.sha3_256"
    [ -f "$cur" ] || die "missing decoded $cur"
    [ -f "$orig" ] || die "missing original $orig"
    [ -f "$chk" ] || die "missing checksum $chk"
    cmp -s "$cur" "$orig" || die "decoded pqsk differs from original"
    chown 0:0 "$cur" "$chk"
    chmod 0600 "$cur" "$chk"
    stat_out=$(stat -c '%u %a' "$cur")
    case "$stat_out" in
        "0 600"|"0 400") ;;
        *) die "unexpected pqsk stat '$stat_out'" ;;
    esac
    echo "fs-helper: decoded $node pqsk verified ($stat_out, checksum present)"
}

cmd_bundle() {
    node=${1:?node required}
    serial=${2:?serial required}
    peer_line=${3:?peer line required}
    check_node "$node"
    check_serial "$serial"
    peer_name=$(printf '%s\n' "$peer_line" | awk '{print $1}')
    check_node "$peer_name"

    bdir="$DEMO/sign/$node/bundle"
    rm -rf "$bdir"
    mkdir -p "$bdir/peers/$peer_name"
    printf '%s\n' "$serial" > "$bdir/SERIAL"
    printf '%s\n' "$peer_line" > "$bdir/peers.conf"

    for f in pqpk wgpk; do
        [ -f "$DEMO/pub/$peer_name/$f" ] || die "missing $DEMO/pub/$peer_name/$f"
        cp "$DEMO/pub/$peer_name/$f" "$bdir/peers/$peer_name/$f"
    done

    chown -R 10001:10001 "$bdir"
    find "$bdir" -type d -exec chmod 0755 {} +
    find "$bdir" -type f -exec chmod 0644 {} +
    echo "fs-helper: prepared bundle for $node (serial=$serial, peer=$peer_name)"
}

cmd_list_bundle() {
    node=${1:?node required}
    check_node "$node"
    bdir="$DEMO/sign/$node/bundle"
    [ -d "$bdir" ] || die "missing bundle dir $bdir"
    (cd "$bdir" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
}

cmd_verify_bundle() {
    node=${1:?node required}
    peer=${2:?peer required}
    check_node "$node"
    check_node "$peer"
    bdir="$DEMO/sign/$node/bundle"
    [ -f "$bdir/SERIAL" ] || die "missing $bdir/SERIAL"
    [ -f "$bdir/peers.conf" ] || die "missing $bdir/peers.conf"
    for f in pqpk wgpk; do
        [ -f "$bdir/peers/$peer/$f" ] || die "missing $bdir/peers/$peer/$f"
        [ -f "$DEMO/pub/$peer/$f" ] || die "missing $DEMO/pub/$peer/$f"
        cmp -s "$bdir/peers/$peer/$f" "$DEMO/pub/$peer/$f" \
            || die "$node bundle peers/$peer/$f differs from pub/$peer/$f"
    done
    echo "fs-helper: $node bundle matches pub/$peer/{pqpk,wgpk}"
}

cmd_own_bundles() {
    for node in node-a node-b; do
        bdir="$DEMO/sign/$node/bundle"
        [ -d "$bdir" ] || die "missing bundle dir $bdir"
        chown -R 0:0 "$bdir"
        find "$bdir" -type d -exec chmod 0755 {} +
        find "$bdir" -type f -exec chmod 0644 {} +
    done
    echo "fs-helper: bundles owned by 0:0"
}

cmd_stage_model() {
    name=${1:?model name required}
    quant=${2:-Q4}
    source_desc=${3:-quarantine-inbox}
    licence=${4:-unknown}
    upstream_sha256=${5:?upstream sha256 required}

    n=$(find "$DEMO/inbox" -maxdepth 1 -type f -name '*.gguf' | wc -l | tr -d '[:space:]')
    [ "$n" -eq 1 ] || die "expected exactly one .gguf in $DEMO/inbox, found $n"
    gguf=$(find "$DEMO/inbox" -maxdepth 1 -type f -name '*.gguf')
    base=$(basename "$gguf")

    rm -rf "$DEMO/models/current"
    mkdir -p "$DEMO/models/current"
    cp "$gguf" "$DEMO/models/current/$base"
    cat > "$DEMO/models/current/model.meta" <<EOF
name=$name
quant=$quant
source=$source_desc
licence=$licence
upstream_sha256=$upstream_sha256
EOF
    chown -R 10001:10001 "$DEMO/models/current"
    chmod 0755 "$DEMO/models/current"
    chmod 0644 "$DEMO/models/current/$base" "$DEMO/models/current/model.meta"
    echo "fs-helper: staged model $base"
}

cmd_stage_policy() {
    src=${1:-/policy-src/policy.example.json}
    [ -f "$src" ] || die "missing policy source $src"
    mkdir -p "$DEMO/policy"
    cp "$src" "$DEMO/policy/policy.json"
    chown -R 10001:10001 "$DEMO/policy"
    chmod 0755 "$DEMO/policy"
    chmod 0644 "$DEMO/policy/policy.json"
    echo "fs-helper: staged policy.json"
}

flip_one_byte() {
    target=$1
    [ -f "$target" ] || die "cannot tamper missing file $target"
    first_oct=$(od -An -N1 -to1 "$target" | tr -d '[:space:]')
    first_dec=$(awk -v o="$first_oct" 'BEGIN { v = 0; for (i = 1; i <= length(o); i++) v = v * 8 + substr(o, i, 1); print v }')
    flipped=$(( (first_dec + 1) % 256 ))
    flipped_oct=$(printf '%03o' "$flipped")
    printf "\\$flipped_oct" | dd of="$target" bs=1 count=1 conv=notrunc status=none
}

cmd_tamper_copy() {
    kind=${1:?kind required (model|policy|bundle)}
    rm -rf "$DEMO/tamper/$kind"
    mkdir -p "$DEMO/tamper"
    case "$kind" in
        model)
            cp -a "$DEMO/models/current" "$DEMO/tamper/model"
            gguf=$(find "$DEMO/tamper/model" -maxdepth 1 -type f -name '*.gguf' | head -n 1)
            [ -n "$gguf" ] || die "no .gguf in tamper copy"
            flip_one_byte "$gguf"
            chown -R 10001:10001 "$DEMO/tamper/model"
            echo "fs-helper: created tampered model copy"
            ;;
        policy)
            mkdir -p "$DEMO/tamper/policy"
            cp "$DEMO/policy/policy.json" "$DEMO/tamper/policy/policy.json"
            cp "$DEMO/policy/policy.json.wfsig2" "$DEMO/tamper/policy/policy.json.wfsig2"
            flip_one_byte "$DEMO/tamper/policy/policy.json"
            chown -R 10001:10001 "$DEMO/tamper/policy"
            echo "fs-helper: created tampered policy copy"
            ;;
        bundle)
            cp -a "$DEMO/sign/node-b/bundle" "$DEMO/tamper/bundle"
            flip_one_byte "$DEMO/tamper/bundle/peers.conf"
            chown -R 10001:10001 "$DEMO/tamper/bundle"
            echo "fs-helper: created tampered node-b bundle copy"
            ;;
        *)
            die "invalid tamper kind '$kind' (expected model, policy, or bundle)"
            ;;
    esac
}

cmd_wipe() {
    rm -rf "$DEMO/pki" "$DEMO/secret" "$DEMO/sign" "$DEMO/keyroll" "$DEMO/tamper"
    echo "fs-helper: wiped pki, secret, sign, keyroll, tamper (kept c2/)"
}

sub=${1:-}
[ -n "$sub" ] || die "subcommand required"
shift
case "$sub" in
    mkdirs)               cmd_mkdirs "$@" ;;
    stat-pki)             cmd_stat_pki "$@" ;;
    publish-trust)        cmd_publish_trust "$@" ;;
    read-ceremony)        cmd_read_ceremony "$@" ;;
    stat-relay-pdf)       cmd_stat_relay_pdf "$@" ;;
    clean-node-keys)      cmd_clean_node_keys "$@" ;;
    stat-node-keys)       cmd_stat_node_keys "$@" ;;
    hash-pqsk)            cmd_hash_pqsk "$@" ;;
    stash-pqsk)           cmd_stash_pqsk "$@" ;;
    check-pqsk-absent)    cmd_check_pqsk_absent "$@" ;;
    verify-decoded-pqsk)  cmd_verify_decoded_pqsk "$@" ;;
    bundle)               cmd_bundle "$@" ;;
    list-bundle)          cmd_list_bundle "$@" ;;
    verify-bundle)        cmd_verify_bundle "$@" ;;
    own-bundles)          cmd_own_bundles "$@" ;;
    stage-model)          cmd_stage_model "$@" ;;
    stage-policy)         cmd_stage_policy "$@" ;;
    tamper-copy)          cmd_tamper_copy "$@" ;;
    wipe)                 cmd_wipe "$@" ;;
    *)                    die "unknown subcommand '$sub'" ;;
esac
