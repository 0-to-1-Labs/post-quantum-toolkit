#!/bin/sh
# One HTTPS request with curl. Exit 0 only when the server gave an HTTP answer.
set -u
echo "client: $(curl --version | sed -n '1s/^\(curl [^ ]*\).*/\1/p'); tls: $(curl --version | sed -n '1s/.*\(OpenSSL\/[^ ]*\).*/\1/p')"
# The PQ setting of curl: an explicit group list (clients/README.md, `PQTK_PQ`).
set --
[ "${PQTK_PQ:-}" = on ] && set -- --curves X25519MLKEM768:SecP384r1MLKEM1024
code=$(curl -sS "$@" --max-time 15 --cacert "$PQTK_CA_FILE" -o /dev/null -w '%{http_code}' "$PQTK_URL/$PQTK_REQUEST_ID") || exit 1
echo "http status: $code"
[ "$code" != 000 ]
