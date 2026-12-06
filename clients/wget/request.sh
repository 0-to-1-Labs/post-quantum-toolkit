#!/bin/sh
# One HTTPS request with GNU Wget. Exit 0 only when the server gave an HTTP answer.
set -u
echo "client: $(wget --version | sed -n '1s/^GNU \(Wget [^ ]*\).*/\1/p'); tls: $(wget --version | grep -o -m1 -E '[+](ssl/[a-z]+)' | cut -c2-)"
out=$(wget --timeout=15 --tries=1 --ca-certificate="$PQTK_CA_FILE" --server-response \
    -O /dev/null "$PQTK_URL/$PQTK_REQUEST_ID" 2>&1)
status=$(printf '%s\n' "$out" | sed -n 's/^ *HTTP\/[0-9.]* \([0-9]*\).*/\1/p' | head -n 1)
if [ -z "$status" ]; then
    echo "wget: $(printf '%s\n' "$out" | grep -m1 -i -E 'error|unable|failed|alert' || printf '%s\n' "$out" | tail -n 1)"
    exit 1
fi
echo "http status: $status"
