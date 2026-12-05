#!/bin/sh
# Smoke test for a probe binary on a host with no Docker (for example macOS).
# It starts `openssl s_server` on the loopback address, runs the probe against
# it, and checks the exact negotiated group.
#   tools/smoke.sh <probe binary> <openssl binary, 3.5 or later> [port]
# The test key is made in a temporary directory and deleted at the end.
set -eu

probe=${1:?usage: smoke.sh <probe> <openssl> [port]}
openssl=${2:?usage: smoke.sh <probe> <openssl> [port]}
port=${3:-14433}

"$openssl" version
dir=$(mktemp -d)
server_pid=
cleanup() {
    [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true
    rm -rf "$dir"
}
trap cleanup EXIT

"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes \
    -keyout "$dir/tls.key" -out "$dir/tls.crt" -days 2 -subj /CN=smoke 2>/dev/null

"$openssl" s_server -accept "127.0.0.1:$port" -www \
    -cert "$dir/tls.crt" -key "$dir/tls.key" \
    -groups X25519MLKEM768/secp384r1 \
    -ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256 \
    -cipher ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305 \
    >"$dir/server.log" 2>&1 &
server_pid=$!

# Wait for the listener: exit code 2 means "no handshake yet".
tries=0
until "$probe" tls "127.0.0.1:$port" --timeout 2 >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -ge 50 ]; then
        echo "smoke: no TLS listener on 127.0.0.1:$port" >&2
        cat "$dir/server.log" >&2
        exit 1
    fi
    sleep 0.2
done

expect() {
    # expect <text> <description>: the text must be in $out.
    case $out in
        *"$1"*) echo "ok: $2" ;;
        *)
            echo "FAIL: $2: no '$1' in:" >&2
            echo "$out" >&2
            exit 1
            ;;
    esac
}

out=$("$probe" tls "127.0.0.1:$port")
expect "negotiated_group: X25519MLKEM768" "default mode negotiates the hybrid group"
expect "server_prefers_hybrid: true" "the server prefers the hybrid group"
expect "cert_strength: classical" "the probe reads the certificate"

out=$("$probe" tls "127.0.0.1:$port" --mode classical-only)
expect "negotiated_group: secp384r1" "classical-only mode negotiates secp384r1"

out=$("$probe" check "127.0.0.1:$port" --profile compat)
expect "PASS" "check --profile compat passes"
expect "accepts_aes128: false" "the server refuses AES-128"

rc=0
out=$("$probe" check "127.0.0.1:$port" --profile pq-required) || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: pq-required must exit 1, not $rc" >&2; exit 1; }
expect "FAIL" "check --profile pq-required fails on a server with a classical fallback"

out=$("$probe" check "127.0.0.1:$port" --profile compat --cross-check --openssl "$openssl")
expect "cross_check: OpenSSL" "the cross-check runs with the local openssl"
expect "secp521r1:X25519MLKEM768:SecP256r1MLKEM768: X25519MLKEM768" "a secp521r1 key share gets the hybrid group"

echo "smoke: all checks passed"
