#!/bin/sh
# Make a known mix of HTTPS requests against a proxy on a Docker network.
#   tools/mix.sh NETWORK HOST:PORT HYBRID CLASSICAL
# HYBRID requests use X25519MLKEM768. CLASSICAL requests use secp384r1.
# Each request is a new TLS connection. The client is curl with OpenSSL 3.5,
# from the pinned nginx image. It does not check the certificate.
set -eu

if [ "$#" -ne 4 ]; then
    echo "usage: tools/mix.sh NETWORK HOST:PORT HYBRID CLASSICAL" >&2
    exit 64
fi
network=$1 target=$2 hybrid=$3 classical=$4
case "$hybrid$classical" in
    *[!0-9]*)
        echo "mix.sh: HYBRID and CLASSICAL must be numbers" >&2
        exit 64
        ;;
esac
case $target in
    *[!A-Za-z0-9.:_-]*)
        echo "mix.sh: HOST:PORT has a character that is not permitted" >&2
        exit 64
        ;;
esac

here=$(dirname "$0")
image=$(sed -n 's/^NGINX_IMAGE=//p' "$here/../images/_shared/versions.env")

# The loop runs in the container: one container for all requests.
docker run --rm --network "$network" "$image" sh -c '
    target=$1 hybrid=$2 classical=$3
    run() { # GROUP COUNT
        i=0
        while [ "$i" -lt "$2" ]; do
            code=$(curl -sk -o /dev/null --max-time 10 --curves "$1" -w "%{http_code}" "https://$target/") || code=000
            [ "$code" != 000 ] || { echo "mix.sh: a request with $1 failed" >&2; exit 1; }
            i=$((i + 1))
        done
    }
    run X25519MLKEM768 "$hybrid"
    run secp384r1 "$classical"
    echo "mix.sh: $hybrid hybrid and $classical classical requests done"
' mix "$target" "$hybrid" "$classical"
