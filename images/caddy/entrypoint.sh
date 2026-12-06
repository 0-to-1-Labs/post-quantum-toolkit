#!/bin/sh
# pqtk-caddy entrypoint. The startup sequence is in pqtk-lib.sh.
set -eu

SERVER=caddy
CONF_NAME=Caddyfile
MODES="http"
STOP_SIGNAL=TERM
# The admin endpoint is off, so Caddy has no reload.
RELOAD_SIGNAL=
# Caddy writes a Unix socket as unix//path.
UNIX_PREFIX=unix/
# Caddy accepts TLS_AES_128_GCM_SHA256 in TLS 1.3, and no setting changes that.
CHECK_FLAGS=--allow-aes128-tls13
# Caddy has its own ACME client (PQTK_ACME=on).
ACME=yes

# A config file with the name *.json is native JSON. Every other file is a Caddyfile.
adapter() {
    case $1 in
        *.json) ;;
        *) printf '%s' "--adapter caddyfile" ;;
    esac
}

proxy_check() {
    # shellcheck disable=SC2046  # the adapter is zero or two arguments
    out=$(caddy validate --config "$1" $(adapter "$1") 2>&1) && return 0
    printf '%s\n' "$out" >&2
    return 1
}

proxy_start() {
    # shellcheck disable=SC2046
    caddy run --config "$1" $(adapter "$1") &
    pid=$!
}

proxy_version() { caddy version | sed 's/^v\([0-9.]*\).*/Caddy \1/'; }

# Caddy uses the TLS code of the Go standard library.
tls_lib_version() { caddy build-info | sed -n 's/^go[[:space:]]*go\([0-9.]*\).*/Go \1 crypto\/tls/p' | head -n 1; }

SECOND_CERT=yes
# No DUAL_LOG_VALUE: Caddy has no log placeholder for the served certificate.

# shellcheck source=images/_shared/pqtk-lib.sh
. /usr/share/pqtk/pqtk-lib.sh
pqtk_main
