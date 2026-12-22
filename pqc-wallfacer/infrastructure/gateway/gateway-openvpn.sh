#!/usr/bin/env bash
# Wallfacer OpenVPN gateway backend (optional Layer 1 Dark Perimeter transport for legacy requirements).
#
# Sourced by gateway-entrypoint.sh AFTER the dual-family peer bundle (wf-verify --role bundle)
# and monotonic SERIAL rollback guard have already passed.
#
# Profiles (WF_OVPN_PROFILE):
#   pqc            (default) TLS 1.3 only, SecP384r1MLKEM1024 (or staged FrodoKEM-1344 via
#                  wf-tls-policy), ML-DSA-87 / SLH-DSA-SHA2-256s certs from wf-ca sign-vpn-csr,
#                  mandatory tls-crypt-v2 (or v1), AEAD data ciphers, crl-verify, ccd-exclusive.
#   legacy-compat  Explicit opt-in requiring WF_ALLOW_LEGACY_CRYPTO=1. Uses isolated
#                  /etc/wallfacer/openssl-legacy-vpn.cnf (TLS 1.2/1.3, hybrid-preferred PQC-to-ECDHE
#                  fallback, ECDSA P-256/P-384/P-521 or RSA >= 3072 certs from an isolated legacy CA).
#                  Still enforces dual-family bundle verification, SERIAL rollback guard, mandatory
#                  256-bit tls-crypt(-v2) control-channel wrapping, AEAD ciphers, crl-verify, and
#                  ccd-exclusive.

is_valid_ipv4() {
    local ip="$1" o
    [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    read -r -a o <<< "$ip"
    [ "${#o[@]}" -eq 4 ] || return 1
    for octet in "${o[@]}"; do
        [ "$((10#$octet))" -le 255 ] || return 1
    done
    return 0
}

cidr_to_ip_mask() {
    local cidr="$1"
    local ip="${cidr%/*}"
    local prefix="${cidr#*/}"
    [ "$ip" != "$cidr" ] || die "WF_OVPN_ADDR '$cidr' must be in IPv4/prefix CIDR form (e.g. 10.77.0.1/24)"
    is_valid_ipv4 "$ip" || die "WF_OVPN_ADDR '$cidr' has invalid IPv4 address '$ip'"
    [[ "$prefix" =~ ^[0-9]{1,2}$ ]] || die "WF_OVPN_ADDR '$cidr' has invalid prefix '$prefix'"
    local p=$((10#$prefix))
    [ "$p" -ge 8 ] && [ "$p" -le 30 ] || die "WF_OVPN_ADDR prefix /$p must be between /8 and /30"
    local mask_int=$(( (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF ))
    OVPN_IP="$ip"
    OVPN_NETMASK="$(( (mask_int >> 24) & 255 )).$(( (mask_int >> 16) & 255 )).$(( (mask_int >> 8) & 255 )).$(( mask_int & 255 ))"
}

ovpn_ossl() {
    env -u OPENSSL_CONF -u OPENSSL_MODULES openssl "$@"
}

verify_ovpn_secret_file() {
    local path="$1"
    local env_pin="${2:-}"
    local label="${3:-secret}"
    [ -f "$path" ] && [ -s "$path" ] || die "OpenVPN $label $path missing or empty"
    local mode
    mode=$(stat -c '%a' "$path")
    case "$mode" in
        400|600) ;;
        *) die "OpenVPN $label $path has unsafe mode $mode (expected 600 or 400)" ;;
    esac
    local expect="$env_pin"
    if [ -z "$expect" ] && [ -f "$path.sha3_256" ]; then
        expect=$(awk '{print $1; exit}' "$path.sha3_256")
    fi
    if [ -n "$expect" ]; then
        expect=$(printf '%s' "$expect" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')
        [[ "$expect" =~ ^[0-9A-F]{64}$ ]] || die "OpenVPN $label SHA3-256 pin is invalid (expected 64 hex chars)"
        local actual
        actual=$(ovpn_ossl dgst -provider default -sha3-256 -r "$path" | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')
        [ "$actual" = "$expect" ] || die "OpenVPN $label $path SHA3-256 mismatch (expected $expect, got $actual)"
        log "OpenVPN $label verified (relay=$WF_KEY_RELAY, SHA3-256=${actual:0:16}...)"
    else
        log "OpenVPN $label loaded (relay=$WF_KEY_RELAY)"
    fi
}

verify_cert_matches_key() {
    local cert="$1"
    local key="$2"
    local cert_fp key_fp
    cert_fp=$(ovpn_ossl x509 -provider default -in "$cert" -pubkey -noout 2>/dev/null \
        | ovpn_ossl pkey -provider default -pubin -outform DER 2>/dev/null \
        | ovpn_ossl dgst -provider default -sha3-256 -r | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]') \
        || die "failed to extract public key from certificate $cert"
    key_fp=$(ovpn_ossl pkey -provider default -in "$key" -pubout -outform DER 2>/dev/null \
        | ovpn_ossl dgst -provider default -sha3-256 -r | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]') \
        || die "failed to derive public key from private key $key"
    [ "${#cert_fp}" -eq 64 ] && [ "$cert_fp" = "$key_fp" ] \
        || die "OpenVPN certificate $cert does not match private key $key"
}

check_pqc_pubkey_text() {
    local text="$1"
    local desc="$2"
    local hdr
    hdr=$(printf '%s\n' "$text" | head -n 1)
    case "$hdr" in
        "ML-DSA-87 Public-Key:"|"SLH-DSA-SHA2-256s Public-Key:") return 0 ;;
        *) die "OpenVPN pqc profile refused $desc key algorithm '${hdr:-unknown}' (expected ML-DSA-87 or SLH-DSA-SHA2-256s)" ;;
    esac
}

check_legacy_pubkey_text() {
    local text="$1"
    local desc="$2"
    local hdr
    hdr=$(printf '%s\n' "$text" | head -n 1)
    case "$hdr" in
        "ML-DSA-87 Public-Key:"|"SLH-DSA-SHA2-256s Public-Key:"|"ED25519 Public-Key:"|"ED448 Public-Key:")
            return 0
            ;;
        "Public-Key:"*)
            local bits
            bits=$(printf '%s\n' "$hdr" | sed -n 's/.*(\([0-9][0-9]*\) bit).*/\1/p')
            if printf '%s\n' "$text" | grep -q 'NIST CURVE:'; then
                local curve
                curve=$(printf '%s\n' "$text" | sed -n 's/.*NIST CURVE: *\([^[:space:]]*\).*/\1/p' | head -n 1)
                case "$curve" in
                    P-256|P-384|P-521) return 0 ;;
                    *) die "OpenVPN legacy-compat refused $desc EC curve '${curve:-unknown}' (allowed: P-256, P-384, P-521)" ;;
                esac
            elif [ -n "$bits" ] && [ "$bits" -ge 3072 ] && printf '%s\n' "$text" | grep -q 'Modulus:'; then
                return 0
            fi
            die "OpenVPN legacy-compat refused weak $desc key '${hdr:-unknown}' (RSA requires >= 3072 bits)"
            ;;
        "RSA Public-Key:"*)
            local bits
            bits=$(printf '%s\n' "$hdr" | sed -n 's/.*(\([0-9][0-9]*\) bit).*/\1/p')
            if [ -n "$bits" ] && [ "$bits" -ge 3072 ]; then
                return 0
            fi
            die "OpenVPN legacy-compat refused weak $desc RSA key (${bits:-unknown} bits; minimum 3072)"
            ;;
        *)
            die "OpenVPN legacy-compat refused $desc key algorithm '${hdr:-unknown}'"
            ;;
    esac
}

verify_ca_chain_algorithms() {
    local chain="$1"
    local profile="$2"
    local tmpdir
    tmpdir=$(mktemp -d)
    awk -v dir="$tmpdir" '
        /-----BEGIN CERTIFICATE-----/ { n++; out = sprintf("%s/c%03d.pem", dir, n); in_c = 1 }
        in_c { print > out }
        /-----END CERTIFICATE-----/ { in_c = 0; close(out) }
        END { if (n == 0) exit 1 }
    ' "$chain" || { rm -rf "$tmpdir"; die "OpenVPN CA chain $chain contains no valid PEM certificates"; }

    local c txt
    for c in "$tmpdir"/c*.pem; do
        txt=$(ovpn_ossl x509 -provider default -in "$c" -pubkey -noout 2>/dev/null \
            | ovpn_ossl pkey -provider default -pubin -text -noout 2>/dev/null || true)
        [ -n "$txt" ] || { rm -rf "$tmpdir"; die "OpenVPN CA chain $chain contains an unreadable certificate"; }
        if [ "$profile" = "pqc" ]; then
            if ! (check_pqc_pubkey_text "$txt" "CA chain"); then
                rm -rf "$tmpdir"
                exit 1
            fi
        fi
    done
    rm -rf "$tmpdir"
}

verify_ovpn_pki() {
    local role="$1"
    local profile="$2"
    local cert="$3"
    local key="$4"
    local ca_chain="$5"
    local crl="$6"
    local require_crl="$7"
    local purpose

    case "$role" in
        server) purpose="sslserver" ;;
        client) purpose="sslclient" ;;
        *) die "unsupported WF_OVPN_ROLE='$role' (expected 'server' or 'client')" ;;
    esac

    [ -f "$ca_chain" ] && [ -s "$ca_chain" ] || die "OpenVPN CA chain $ca_chain missing or empty"
    if [ "$require_crl" = "1" ]; then
        [ -f "$crl" ] && [ -s "$crl" ] || die "OpenVPN CRL $crl missing or empty (WF_OVPN_REQUIRE_CRL=1)"
    fi
    [ -f "$cert" ] && [ -s "$cert" ] || die "OpenVPN $role certificate $cert missing or empty"
    verify_cert_matches_key "$cert" "$key"

    local leaf_txt
    leaf_txt=$(ovpn_ossl x509 -provider default -in "$cert" -pubkey -noout 2>/dev/null \
        | ovpn_ossl pkey -provider default -pubin -text -noout 2>/dev/null || true)
    [ -n "$leaf_txt" ] || die "failed to inspect OpenVPN $role certificate $cert"

    case "$profile" in
        pqc)
            check_pqc_pubkey_text "$leaf_txt" "$role certificate"
            verify_ca_chain_algorithms "$ca_chain" "pqc"
            if command -v wf-tls-policy >/dev/null 2>&1; then
                local tls_env
                tls_env=$(wf-tls-policy --env) || die "wf-tls-policy validation failed"
                eval "$tls_env"
                OVPN_OPENSSL_CONF="$OPENSSL_CONF"
            else
                OVPN_OPENSSL_CONF=/etc/ssl/openssl-wallfacer.cnf
            fi
            [ -f "$OVPN_OPENSSL_CONF" ] || die "missing OpenSSL config $OVPN_OPENSSL_CONF for pqc profile"
            if [ "${WF_TLS_KEX_PROFILE:-mlkem1024}" = "frodokem1344" ]; then
                OVPN_TLS_GROUPS="p521_frodo1344aes:frodo1344aes:p521_frodo1344shake:frodo1344shake:p521_hqc5:hqc5:SecP384r1MLKEM1024"
            else
                OVPN_TLS_GROUPS="SecP384r1MLKEM1024"
            fi
            ;;
        legacy-compat)
            [ "${WF_ALLOW_LEGACY_CRYPTO:-0}" = "1" ] \
                || die "WF_OVPN_PROFILE=legacy-compat requires explicit WF_ALLOW_LEGACY_CRYPTO=1"
            check_legacy_pubkey_text "$leaf_txt" "$role certificate"
            OVPN_OPENSSL_CONF="${WF_OVPN_LEGACY_OPENSSL_CONF:-/etc/wallfacer/openssl-legacy-vpn.cnf}"
            [ -f "$OVPN_OPENSSL_CONF" ] || die "missing legacy OpenVPN OpenSSL config $OVPN_OPENSSL_CONF"
            OVPN_TLS_GROUPS="SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp384r1:prime256v1"
            log "WARNING legacy-compat profile active: classical TLS 1.2/1.3 & ECDSA/RSA>=3072 permitted for legacy clients; tls-crypt-${WF_OVPN_TLS_CRYPT_MODE} 256-bit PSK remains mandatory"
            ;;
        *)
            die "unsupported WF_OVPN_PROFILE='$profile' (expected 'pqc' or 'legacy-compat')"
            ;;
    esac

    ovpn_ossl verify -provider default -x509_strict -purpose "$purpose" \
        -CAfile "$ca_chain" "$cert" >/dev/null 2>&1 \
        || die "OpenVPN $role certificate $cert failed x509_strict + $purpose verification against $ca_chain"
}

validate_tls_crypt_key() {
    local mode="$1"
    local role="$2"
    local path="$3"
    local expected_hdr
    case "$mode:$role" in
        v2:server) expected_hdr="-----BEGIN OpenVPN tls-crypt-v2 server key-----" ;;
        v2:client) expected_hdr="-----BEGIN OpenVPN tls-crypt-v2 client key-----" ;;
        v1:server|v1:client) expected_hdr="-----BEGIN OpenVPN Static key V1-----" ;;
        *) die "unsupported WF_OVPN_TLS_CRYPT_MODE='$mode' (expected 'v2' or 'v1')" ;;
    esac
    grep -Fqx -e "$expected_hdr" "$path" \
        || die "OpenVPN tls-crypt-$mode key $path missing expected header '$expected_hdr'"
}

apply_ovpn_ruleset() {
    local pub_if="$1"
    local tun_dev="$2"
    local role="$3"
    local l4proto="$4"
    local port="$5"
    local fwd_if="$6"
    local ingress_rule=""
    local fwd=""

    if [ "$role" = "server" ]; then
        ingress_rule="iifname \"$pub_if\" $l4proto dport $port accept"
    fi
    if [ -n "$fwd_if" ]; then
        fwd="iifname \"$tun_dev\" oifname \"$fwd_if\" accept
        iifname \"$fwd_if\" oifname \"$tun_dev\" ct state established,related accept"
    fi

    nft -f - <<EOF
table inet wallfacer
delete table inet wallfacer
table inet wallfacer {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state invalid drop
        ct state established,related accept
        iifname "$pub_if" icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
        $ingress_rule
        iifname "$tun_dev" accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        # Docker enables br_netfilter, so container-to-container traffic on one bridge passes
        # here too. Bridge ports are veth*; routed egress (veth -> public NIC) still drops.
        iifname "veth*" oifname "veth*" accept
        $fwd
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
    chain holddown_in {
        type filter hook input priority filter - 10; policy accept;
    }
    chain holddown_fwd {
        type filter hook forward priority filter - 10; policy accept;
    }
    chain holddown_out {
        type filter hook output priority filter - 10; policy accept;
    }
}
EOF
}

run_openvpn_gateway() {
    WF_OVPN_ROLE=${WF_OVPN_ROLE:-server}
    WF_OVPN_PROFILE=${WF_OVPN_PROFILE:-pqc}
    WF_ALLOW_LEGACY_CRYPTO=${WF_ALLOW_LEGACY_CRYPTO:-0}
    WF_OVPN_PROTO=${WF_OVPN_PROTO:-udp}
    WF_OVPN_PORT=${WF_OVPN_PORT:-1194}
    WF_OVPN_DEV=${WF_OVPN_DEV:-wfovpn0}
    WF_OVPN_ADDR=${WF_OVPN_ADDR:-${WF_WG_ADDR:-10.77.0.1/24}}
    WF_OVPN_TLS_CRYPT_MODE=${WF_OVPN_TLS_CRYPT_MODE:-v2}
    WF_OVPN_REQUIRE_CRL=${WF_OVPN_REQUIRE_CRL:-1}
    WF_OVPN_RENEG_SEC=${WF_OVPN_RENEG_SEC:-1800}
    WF_OVPN_KEEPALIVE=${WF_OVPN_KEEPALIVE:-"10 60"}
    WF_OVPN_VERB=${WF_OVPN_VERB:-3}
    WF_OVPN_KEY_SHA3_256=${WF_OVPN_KEY_SHA3_256:-}
    WF_OVPN_TLS_CRYPT_SHA3_256=${WF_OVPN_TLS_CRYPT_SHA3_256:-}
    WF_OVPN_REMOTE=${WF_OVPN_REMOTE:-}
    WF_OVPN_VERIFY_CN=${WF_OVPN_VERIFY_CN:-}

    command -v openvpn >/dev/null 2>&1 || die "openvpn binary not installed in gateway image"
    [ -c /dev/net/tun ] || die "/dev/net/tun missing (mount --device /dev/net/tun or use compose.openvpn.yaml)"

    case "$WF_OVPN_ROLE" in
        server|client) ;;
        *) die "unsupported WF_OVPN_ROLE='$WF_OVPN_ROLE' (expected 'server' or 'client')" ;;
    esac
    case "$WF_OVPN_TLS_CRYPT_MODE" in
        v2|v1) ;;
        *) die "unsupported WF_OVPN_TLS_CRYPT_MODE='$WF_OVPN_TLS_CRYPT_MODE' (expected 'v2' or 'v1')" ;;
    esac
    case "$WF_OVPN_REQUIRE_CRL" in
        0|1) ;;
        *) die "WF_OVPN_REQUIRE_CRL must be 0 or 1 (got '$WF_OVPN_REQUIRE_CRL')" ;;
    esac
    [[ "$WF_OVPN_DEV" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad WF_OVPN_DEV: $WF_OVPN_DEV"
    [[ "$WF_OVPN_PORT" =~ ^[0-9]+$ ]] && [ "$WF_OVPN_PORT" -ge 1 ] && [ "$WF_OVPN_PORT" -le 65535 ] \
        || die "bad WF_OVPN_PORT: $WF_OVPN_PORT (expected 1..65535)"
    [[ "$WF_OVPN_RENEG_SEC" =~ ^[0-9]+$ ]] && [ "$WF_OVPN_RENEG_SEC" -ge 60 ] && [ "$WF_OVPN_RENEG_SEC" -le 3600 ] \
        || die "bad WF_OVPN_RENEG_SEC: $WF_OVPN_RENEG_SEC (expected 60..3600)"

    local ovpn_proto l4proto
    case "$WF_OVPN_PROTO:$WF_OVPN_ROLE" in
        udp:server|udp4:server)   ovpn_proto="udp4";        l4proto="udp" ;;
        udp6:server)              ovpn_proto="udp6";        l4proto="udp" ;;
        tcp:server|tcp4:server)   ovpn_proto="tcp4-server"; l4proto="tcp" ;;
        tcp6:server)              ovpn_proto="tcp6-server"; l4proto="tcp" ;;
        udp:client|udp4:client)   ovpn_proto="udp4";        l4proto="udp" ;;
        udp6:client)              ovpn_proto="udp6";        l4proto="udp" ;;
        tcp:client|tcp4:client)   ovpn_proto="tcp4-client"; l4proto="tcp" ;;
        tcp6:client)              ovpn_proto="tcp6-client"; l4proto="tcp" ;;
        *) die "unsupported WF_OVPN_PROTO='$WF_OVPN_PROTO' (expected udp, udp4, udp6, tcp, tcp4, or tcp6)" ;;
    esac

    local cert key tc_key tc_directive
    cert="$WF_SECRET/${WF_OVPN_ROLE}.crt"
    key="$WF_SECRET/${WF_OVPN_ROLE}.key"
    if [ "$WF_OVPN_TLS_CRYPT_MODE" = "v2" ]; then
        tc_key="$WF_SECRET/tls-crypt-v2.key"
        tc_directive="tls-crypt-v2"
    else
        tc_key="$WF_SECRET/tls-crypt.key"
        tc_directive="tls-crypt"
    fi

    verify_ovpn_secret_file "$key" "$WF_OVPN_KEY_SHA3_256" "${WF_OVPN_ROLE} key"
    verify_ovpn_secret_file "$tc_key" "$WF_OVPN_TLS_CRYPT_SHA3_256" "tls-crypt-${WF_OVPN_TLS_CRYPT_MODE} key"
    validate_tls_crypt_key "$WF_OVPN_TLS_CRYPT_MODE" "$WF_OVPN_ROLE" "$tc_key"

    local ca_chain="$WF_BUNDLE/ca-chain.pem"
    local crl="$WF_BUNDLE/crl.pem"
    verify_ovpn_pki "$WF_OVPN_ROLE" "$WF_OVPN_PROFILE" "$cert" "$key" "$ca_chain" "$crl" "$WF_OVPN_REQUIRE_CRL"

    local run_dir=/run/wallfacer/openvpn
    local ccd_dir="$run_dir/ccd"
    local ovpn_conf="$run_dir/openvpn.conf"
    local status_log="$run_dir/status.log"
    rm -rf "$run_dir"
    install -d -m 0700 "$run_dir" "$ccd_dir"

    local npeers=0
    local remote_host="" remote_port="$WF_OVPN_PORT" verify_cn=""
    if [ "$WF_OVPN_ROLE" = "server" ]; then
        cidr_to_ip_mask "$WF_OVPN_ADDR"
        while read -r cn static_ip iroute_net iroute_mask _rest; do
            case "$cn" in ''|'#'*) continue ;; esac
            [[ "$cn" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad peer CN in peers.conf: $cn"
            [ -n "${static_ip:-}" ] && is_valid_ipv4 "$static_ip" \
                || die "bad static IPv4 '$static_ip' for peer '$cn' in peers.conf"
            {
                printf 'ifconfig-push %s %s\n' "$static_ip" "$OVPN_NETMASK"
                if [ -n "${iroute_net:-}" ] || [ -n "${iroute_mask:-}" ]; then
                    is_valid_ipv4 "${iroute_net:-}" && is_valid_ipv4 "${iroute_mask:-}" \
                        || die "bad iroute '$iroute_net $iroute_mask' for peer '$cn'"
                    printf 'iroute %s %s\n' "$iroute_net" "$iroute_mask"
                fi
            } > "$ccd_dir/$cn"
            chmod 0600 "$ccd_dir/$cn"
            npeers=$((npeers + 1))
        done < "$WF_BUNDLE/peers.conf"
        [ "$npeers" -gt 0 ] || die "no peers in bundle peers.conf"
    else
        while read -r cn endpoint _rest; do
            case "$cn" in ''|'#'*) continue ;; esac
            [[ "$cn" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad server CN in peers.conf: $cn"
            verify_cn="$cn"
            if [ -n "${endpoint:-}" ] && [ "$endpoint" != "-" ]; then
                if [[ "$endpoint" == *:* ]]; then
                    remote_host="${endpoint%:*}"
                    remote_port="${endpoint##*:}"
                else
                    remote_host="$endpoint"
                fi
            fi
            npeers=1
            break
        done < "$WF_BUNDLE/peers.conf"
        if [ -n "$WF_OVPN_VERIFY_CN" ]; then
            [[ "$WF_OVPN_VERIFY_CN" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad WF_OVPN_VERIFY_CN: $WF_OVPN_VERIFY_CN"
            verify_cn="$WF_OVPN_VERIFY_CN"
        fi
        if [ -n "$WF_OVPN_REMOTE" ]; then
            if [[ "$WF_OVPN_REMOTE" == *:* ]]; then
                remote_host="${WF_OVPN_REMOTE%:*}"
                remote_port="${WF_OVPN_REMOTE##*:}"
            else
                remote_host="$WF_OVPN_REMOTE"
            fi
        fi
        [ -n "$verify_cn" ] || die "OpenVPN client requires a server CN in bundle peers.conf or WF_OVPN_VERIFY_CN"
        [ -n "$remote_host" ] && [[ "$remote_host" =~ ^[A-Za-z0-9.:_-]+$ ]] \
            || die "OpenVPN client requires a valid remote host in peers.conf or WF_OVPN_REMOTE"
        [[ "$remote_port" =~ ^[0-9]+$ ]] && [ "$remote_port" -ge 1 ] && [ "$remote_port" -le 65535 ] \
            || die "bad OpenVPN remote port '$remote_port'"
    fi

    # Write OpenVPN configuration (mode 0600 on tmpfs /run)
    {
        if [ "$WF_OVPN_ROLE" = "server" ]; then
            printf 'mode server\n'
            printf 'tls-server\n'
            printf 'proto %s\n' "$ovpn_proto"
            printf 'port %s\n' "$WF_OVPN_PORT"
            if [ "$WF_LISTEN_ADDR" != "0.0.0.0" ] && [ "$WF_LISTEN_ADDR" != "::" ]; then
                printf 'local %s\n' "$WF_LISTEN_ADDR"
            fi
            printf 'dev %s\n' "$WF_OVPN_DEV"
            printf 'dev-type tun\n'
            printf 'topology subnet\n'
            printf 'ifconfig %s %s\n' "$OVPN_IP" "$OVPN_NETMASK"
            printf 'push "topology subnet"\n'
            printf 'client-config-dir %s\n' "$ccd_dir"
            printf 'ccd-exclusive\n'
            printf 'dh none\n'
            printf 'remote-cert-tls client\n'
            printf 'keepalive %s\n' "$WF_OVPN_KEEPALIVE"
            printf 'status %s 5\n' "$status_log"
            printf 'status-version 3\n'
        else
            printf 'client\n'
            printf 'nobind\n'
            printf 'proto %s\n' "$ovpn_proto"
            printf 'remote %s %s\n' "$remote_host" "$remote_port"
            printf 'dev %s\n' "$WF_OVPN_DEV"
            printf 'dev-type tun\n'
            printf 'topology subnet\n'
            printf 'remote-cert-tls server\n'
            printf 'verify-x509-name %s name\n' "$verify_cn"
        fi
        printf 'ca %s\n' "$ca_chain"
        printf 'cert %s\n' "$cert"
        printf 'key %s\n' "$key"
        if [ -f "$crl" ]; then
            printf 'crl-verify %s\n' "$crl"
        fi
        printf '%s %s\n' "$tc_directive" "$tc_key"
        if [ "$WF_OVPN_PROFILE" = "pqc" ]; then
            printf 'tls-version-min 1.3\n'
            printf 'tls-groups %s\n' "$OVPN_TLS_GROUPS"
            printf 'tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256\n'
        else
            printf 'tls-version-min 1.2\n'
            printf 'tls-groups %s\n' "$OVPN_TLS_GROUPS"
            printf 'tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256\n'
            printf 'tls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384:TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256:TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256\n'
        fi
        printf 'data-ciphers AES-256-GCM:CHACHA20-POLY1305\n'
        printf 'reneg-sec %s\n' "$WF_OVPN_RENEG_SEC"
        printf 'auth-nocache\n'
        printf 'persist-key\n'
        printf 'persist-tun\n'
        printf 'script-security 1\n'
        if [ "$l4proto" = "udp" ]; then
            printf 'explicit-exit-notify 1\n'
        fi
        printf 'verb %s\n' "$WF_OVPN_VERB"
    } > "$ovpn_conf"
    chmod 0600 "$ovpn_conf"

    # Install Dark Perimeter nftables ruleset and engage hold-down BEFORE OpenVPN starts.
    HOLD=""
    hold_on() {
        [ "$HOLD" = on ] && return 0
        nft add rule inet wallfacer holddown_in iifname "$WF_OVPN_DEV" drop
        nft add rule inet wallfacer holddown_fwd iifname "$WF_OVPN_DEV" drop
        nft add rule inet wallfacer holddown_fwd oifname "$WF_OVPN_DEV" drop
        nft add rule inet wallfacer holddown_out oifname "$WF_OVPN_DEV" drop
        HOLD=on
        log "holddown ON ($1)"
    }
    hold_off() {
        [ "$HOLD" = off ] && return 0
        nft flush chain inet wallfacer holddown_in
        nft flush chain inet wallfacer holddown_fwd
        nft flush chain inet wallfacer holddown_out
        HOLD=off
        log "holddown OFF (OpenVPN tunnel ready, role=$WF_OVPN_ROLE, profile=$WF_OVPN_PROFILE, tls-crypt=$WF_OVPN_TLS_CRYPT_MODE)"
    }

    apply_ovpn_ruleset "$WF_PUBLIC_IF" "$WF_OVPN_DEV" "$WF_OVPN_ROLE" "$l4proto" "$WF_OVPN_PORT" "$WF_FORWARD_IF"
    hold_on "startup"

    log "bundle serial=$serial peers=$npeers backend=openvpn role=$WF_OVPN_ROLE profile=$WF_OVPN_PROFILE proto=$l4proto port=$WF_OVPN_PORT tls_crypt=$WF_OVPN_TLS_CRYPT_MODE"

    OPENSSL_CONF="$OVPN_OPENSSL_CONF" openvpn --config "$ovpn_conf" &
    OVPN_PID=$!
    trap 'kill "$OVPN_PID" 2>/dev/null || true; wait "$OVPN_PID" 2>/dev/null || true; exit 0' TERM INT

    while kill -0 "$OVPN_PID" 2>/dev/null; do
        if ip -4 -o addr show dev "$WF_OVPN_DEV" 2>/dev/null | grep -q 'inet '; then
            hold_off
        else
            hold_on "OpenVPN interface $WF_OVPN_DEV has no active tunnel IP"
        fi
        sleep "$WF_POLL"
    done

    die "openvpn exited; restart policy brings the gateway back with holddown on"
}
