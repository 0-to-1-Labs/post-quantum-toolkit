#!/bin/sh
# One HTTPS request with `openssl s_client`. Exit 0 only when the server gave an HTTP answer.
set -u
echo "client: openssl s_client $(openssl version | cut -d' ' -f2); tls: $(openssl version | cut -d' ' -f1,2)"
address=${PQTK_URL#https://}
host=${address%%:*}
# The PQ setting of s_client: an explicit group list (clients/README.md, `PQTK_PQ`).
set --
[ "${PQTK_PQ:-}" = on ] && set -- -groups X25519MLKEM768:SecP384r1MLKEM1024
answer=$(printf 'GET /%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$PQTK_REQUEST_ID" "$host" \
    | timeout 15 openssl s_client "$@" -connect "$address" -servername "$host" \
        -CAfile "$PQTK_CA_FILE" -verify_return_error -quiet 2>/tmp/err)
status=$(printf '%s\n' "$answer" | sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p')
if [ -z "$status" ]; then
    echo "error: $(grep -m1 -E 'error:|alert|verify error|unknown|No such' /tmp/err || head -n 1 /tmp/err)"
    exit 1
fi
echo "http status: $status"
