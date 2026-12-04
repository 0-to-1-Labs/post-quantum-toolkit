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

proxy_start() {
    haproxy -W -db -f "$1" &
    pid=$!
}

proxy_version() { haproxy -v | sed -n 's/^HAProxy version \([^ ]*\).*/HAProxy \1/p'; }

tls_lib_version() { haproxy -vv | sed -n 's/^Running on SSL library version : \([A-Za-z-]* [^ ]*\).*/\1/p'; }

# shellcheck source=images/_shared/pqtk-lib.sh
. /usr/share/pqtk/pqtk-lib.sh
pqtk_main
