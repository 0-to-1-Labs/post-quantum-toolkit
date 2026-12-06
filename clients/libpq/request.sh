#!/bin/sh
# One PostgreSQL connection with psql (libpq) through a proxy that ends TLS.
# `sslnegotiation=direct` (PostgreSQL 17 and later) starts with the TLS handshake. Without
# it, libpq sends a PostgreSQL message first, and a TLS proxy cannot answer that.
# Exit 0 only when the query gave its answer.
set -u
echo "client: psql (libpq) $(psql --version | sed 's/^psql (PostgreSQL) \([^ ]*\).*/\1/'); tls: $(openssl version 2>/dev/null | cut -d' ' -f1,2 || echo 'the OpenSSL of the base image')"
address=${PQTK_URL#https://}
out=$(psql "host=${address%%:*} port=${address##*:} user=postgres dbname=postgres sslmode=verify-full sslrootcert=$PQTK_CA_FILE sslnegotiation=direct connect_timeout=15" -Atc "select 'request $PQTK_REQUEST_ID'" 2>&1)
if [ "$out" != "request $PQTK_REQUEST_ID" ]; then
    echo "error: $(printf '%s\n' "$out" | head -n 1 | sed 's/^psql: error: //')"
    exit 1
fi
echo "http status: none (the query gave its answer)"
