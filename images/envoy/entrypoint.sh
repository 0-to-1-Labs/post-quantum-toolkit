#!/bin/sh
# pqtk-envoy entrypoint. The startup sequence is in pqtk-lib.sh.
set -eu

SERVER=envoy
CONF_NAME=envoy.yaml
MODES="http"
STOP_SIGNAL=TERM
# Envoy has no reload of a static config.
RELOAD_SIGNAL=
# The Envoy template takes the bare path.
UNIX_PREFIX=
# Envoy accepts TLS_AES_128_GCM_SHA256 in TLS 1.3, and no setting changes that.
CHECK_FLAGS=--allow-aes128-tls13

proxy_check() {
    out=$(envoy --mode validate -c "$1" --log-level error 2>&1) && return 0
    printf '%s\n' "$out" >&2
    return 1
}

proxy_start() {
    # Envoy writes the access log in batches. One second keeps a log reader current.
    envoy -c "$1" --log-level warn --file-flush-interval-msec 1000 &
    pid=$!
}

proxy_version() { envoy --version | sed -n 's|.*version: [0-9a-f]*/\([0-9.]*\)/.*|Envoy \1|p'; }

# Envoy prints the library name and no version.
tls_lib_version() { envoy --version | sed -n 's|.*/\([A-Za-z]*SSL\)[^/]*$|\1|p'; }

# The proxy can write a second copy of the access log to a file.
LOG_FILE=yes

SECOND_CERT=yes
DUAL_PREFERS=classical
# No DUAL_LOG_VALUE: Envoy has no log value for the served certificate (UG-18).

# shellcheck source=images/_shared/pqtk-lib.sh
. /usr/share/pqtk/pqtk-lib.sh
pqtk_main
