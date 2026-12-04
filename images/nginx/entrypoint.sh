#!/bin/sh
# pqtk-nginx entrypoint. The startup sequence is in pqtk-lib.sh.
set -eu

SERVER=nginx
CONF_NAME=nginx.conf
MODES="http tcp"
STOP_SIGNAL=QUIT
RELOAD_SIGNAL=HUP
UNIX_PREFIX=unix:

proxy_check() { nginx -t -q -c "$1"; }

proxy_start() {
    nginx -c "$1" -g 'daemon off;' &
    pid=$!
}

proxy_version() { nginx -v 2>&1 | sed 's/^nginx version: //'; }

tls_lib_version() {
    lib=$(nginx -V 2>&1 | sed -n 's/.*running with \(OpenSSL [^ ]*\).*/\1/p')
    [ -n "$lib" ] || lib=$(nginx -V 2>&1 | sed -n 's/^built with \(OpenSSL [^ ]*\).*/\1/p')
    printf '%s' "$lib"
}

# The proxy can write a second copy of the access log to a file.
LOG_FILE=yes

# shellcheck source=images/_shared/pqtk-lib.sh
. /usr/share/pqtk/pqtk-lib.sh
pqtk_main
