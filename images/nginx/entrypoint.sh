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

# FIPS variant: a config with one TLS client context that uses GROUP. It needs no certificate.
fips_canary() {
    cat >"$1" <<EOF
pid $RUN_DIR/canary.pid;
error_log /dev/stderr warn;
events {}
http {
    client_body_temp_path $RUN_DIR/client_body;
    proxy_temp_path $RUN_DIR/proxy;
    fastcgi_temp_path $RUN_DIR/fastcgi;
    uwsgi_temp_path $RUN_DIR/uwsgi;
    scgi_temp_path $RUN_DIR/scgi;
    server {
        listen 127.0.0.1:8499;
        location / {
            proxy_pass https://127.0.0.1:8498;
            proxy_ssl_conf_command Groups $2;
        }
    }
}
EOF
}

# The proxy can write a second copy of the access log to a file.
LOG_FILE=yes

SECOND_CERT=yes
# shellcheck disable=SC2016  # an nginx variable, not a shell one
DUAL_LOG_VALUE='$pqtk_cert_sig'

# shellcheck source=images/_shared/pqtk-lib.sh
. /usr/share/pqtk/pqtk-lib.sh
pqtk_main
