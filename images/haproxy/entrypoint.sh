#!/bin/sh
# pqtk-haproxy entrypoint. The startup sequence is in pqtk-lib.sh.
set -eu

SERVER=haproxy
CONF_NAME=haproxy.cfg
MODES="http tcp"
# The master process: SIGUSR1 is a graceful stop, SIGUSR2 is a reload.
STOP_SIGNAL=USR1
RELOAD_SIGNAL=USR2
UNIX_PREFIX=unix@

proxy_check() { haproxy -c -q -f "$1"; }

# HAProxy writes its own messages to the log target also, for example
# "Proxy pqtk_tls stopped" at a reload. Stdout must hold JSON access log lines
# only, so a filter sends every other line to stderr.
proxy_start() {
    fifo=$RUN_DIR/stdout.fifo
    rm -f "$fifo"
    mkfifo "$fifo"
    sed -u -n -e '/^{/p' -e '/^{/!w /dev/stderr' <"$fifo" &
    haproxy -W -db -f "$1" >"$fifo" &
    pid=$!
}

proxy_version() { haproxy -v | sed -n 's/^HAProxy version \([^ ]*\).*/HAProxy \1/p'; }

tls_lib_version() { haproxy -vv | sed -n 's/^Running on SSL library version : \([A-Za-z-]* [^ ]*\).*/\1/p'; }

# FIPS variant: a config with one TLS server line that uses GROUP. It needs no certificate.
fips_canary() {
    cat >"$1" <<EOF
defaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s
frontend canary_in
    bind 127.0.0.1:8499
    default_backend canary
backend canary
    server s 127.0.0.1:8498 ssl verify none curves $2
EOF
}

SECOND_CERT=yes
DUAL_SERIALS=yes
DUAL_PREFERS=classical
DUAL_LOG_VALUE='%[var(sess.pqtk_sig)]'

# shellcheck source=images/_shared/pqtk-lib.sh
. /usr/share/pqtk/pqtk-lib.sh
pqtk_main
