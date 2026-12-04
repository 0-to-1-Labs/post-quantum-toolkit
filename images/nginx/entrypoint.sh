#!/bin/sh
# dk-nginx entrypoint.
#   1. Render the nginx config from the profile and the DK_* variables.
#   2. Check the config with `nginx -t`.
#   3. Start nginx.
#   4. Run the self-test: a real handshake against the local listener.
#   5. If the self-test fails: print the reason, stop nginx, exit non-zero.
#   6. Print one status line, and one line per active limit.
# Status lines go to stderr. Stdout carries the JSON access log only.
set -eu

NAME=dk-nginx
PROBE=dk-probe
TEMPLATE=/etc/dk/nginx.conf.template
RUN_DIR=/tmp/dk
CONF=$RUN_DIR/nginx.conf

log() { printf '%s: %s\n' "$NAME" "$*" >&2; }
fail() {
    log "ERROR: $*"
    exit 1
}

DK_PROFILE=${DK_PROFILE:-compat}
DK_LISTEN=${DK_LISTEN:-8443}
DK_CERT=${DK_CERT:-/certs/tls.crt}
DK_KEY=${DK_KEY:-/certs/tls.key}
DK_SELFTEST=${DK_SELFTEST:-on}
DK_BACKEND=${DK_BACKEND:-}

# -- Check the variables. A value goes into the nginx config, so the set of
# -- characters is small. This stops config injection through a variable.
safe() {
    case $2 in
        '' | *[!A-Za-z0-9._:/@\[\]-]*) fail "$1 has a character that is not permitted: '$2'" ;;
    esac
}

[ -n "$DK_BACKEND" ] || fail "DK_BACKEND is not set. Set it to the backend address, for example app:8080."
safe DK_BACKEND "$DK_BACKEND"
safe DK_CERT "$DK_CERT"
safe DK_KEY "$DK_KEY"

case $DK_LISTEN in
    '' | *[!0-9]*) fail "DK_LISTEN must be a port number: '$DK_LISTEN'" ;;
esac
if [ "$DK_LISTEN" -le 1024 ] || [ "$DK_LISTEN" -gt 65535 ]; then
    fail "DK_LISTEN must be from 1025 to 65535. The image runs as a non-root user."
fi

case $DK_SELFTEST in
    on | off) ;;
    *) fail "DK_SELFTEST must be 'on' or 'off': '$DK_SELFTEST'" ;;
esac

case $DK_PROFILE in
    compat) ;;
    pq-required | cnsa) fail "the profile '$DK_PROFILE' is not available in this image version. Use 'compat'." ;;
    *) fail "unknown profile '$DK_PROFILE'. Use 'compat'." ;;
esac

[ -r "$DK_CERT" ] || fail "cannot read the certificate file $DK_CERT (DK_CERT)"
[ -r "$DK_KEY" ] || fail "cannot read the key file $DK_KEY (DK_KEY). The image runs as uid $(id -u)."

# -- 1. Render. The group list comes from profiles.toml, through the probe.
# -- DK_FALLBACK_GROUPS replaces the classical fallback tier only.
set -- profile "$DK_PROFILE" --syntax openssl
if [ "${DK_FALLBACK_GROUPS+set}" = set ]; then
    set -- "$@" --fallback-groups "$DK_FALLBACK_GROUPS"
fi
DK_GROUPS=$("$PROBE" "$@") || fail "cannot make the group list for the profile '$DK_PROFILE' (see the line above)"
[ -n "$DK_GROUPS" ] || fail "the group list for the profile '$DK_PROFILE' is empty"
# The cipher suites come from profiles.toml also: one list for TLS 1.3, one for TLS 1.2.
DK_CIPHERSUITES=$("$PROBE" profile "$DK_PROFILE" --syntax openssl-ciphersuites) ||
    fail "cannot make the TLS 1.3 cipher suite list for the profile '$DK_PROFILE'"
DK_CIPHERS=$("$PROBE" profile "$DK_PROFILE" --syntax openssl-ciphers) ||
    fail "cannot make the TLS 1.2 cipher list for the profile '$DK_PROFILE'"
[ -n "$DK_CIPHERSUITES" ] || fail "the TLS 1.3 cipher suite list for the profile '$DK_PROFILE' is empty"
[ -n "$DK_CIPHERS" ] || fail "the TLS 1.2 cipher list for the profile '$DK_PROFILE' is empty"

mkdir -p "$RUN_DIR"
export DK_PROFILE DK_LISTEN DK_CERT DK_KEY DK_BACKEND DK_GROUPS DK_CIPHERSUITES DK_CIPHERS
# shellcheck disable=SC2016  # envsubst needs the literal names
envsubst '${DK_PROFILE} ${DK_LISTEN} ${DK_CERT} ${DK_KEY} ${DK_BACKEND} ${DK_GROUPS} ${DK_CIPHERSUITES} ${DK_CIPHERS}' \
    <"$TEMPLATE" >"$CONF"

# -- 2. Check.
nginx -t -q -c "$CONF" || fail "nginx refused the rendered config $CONF"

# -- 3. Start.
nginx -c "$CONF" -g 'daemon off;' &
pid=$!
trap 'kill -QUIT "$pid" 2>/dev/null || true' TERM QUIT INT
trap 'kill -HUP "$pid" 2>/dev/null || true' HUP

stop_nginx() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

# -- 4. Self-test.
if [ "$DK_SELFTEST" = on ]; then
    # Exit code 2 means "no handshake". Retry while nginx opens the port; stop after 10 s.
    tries=0
    while :; do
        rc=0
        out=$("$PROBE" check "127.0.0.1:$DK_LISTEN" --profile "$DK_PROFILE" --timeout 5 2>&1) || rc=$?
        [ "$rc" -eq 2 ] || break
        kill -0 "$pid" 2>/dev/null || break
        tries=$((tries + 1))
        [ "$tries" -lt 50 ] || break
        sleep 0.2
    done

    # -- 5. Fail closed.
    if [ "$rc" -ne 0 ]; then
        log "self-test FAILED (probe exit code $rc). This container cannot prove PQ key exchange. It stops now."
        printf '%s\n' "$out" | while IFS= read -r line; do log "  $line"; done
        stop_nginx
        exit 1
    fi

    group=$(printf '%s\n' "$out" | sed -n 's/^negotiated_group: //p' | head -n 1)
    cipher=$(printf '%s\n' "$out" | sed -n 's/^cipher_suite: //p' | head -n 1)
    if [ -z "$group" ]; then
        log "self-test FAILED: the probe passed but printed no group. It stops now."
        stop_nginx
        exit 1
    fi

    # -- 6. Status.
    nginx_version=$(nginx -v 2>&1 | sed 's/^nginx version: //')
    tls_lib=$(nginx -V 2>&1 | sed -n 's/.*running with \(OpenSSL [^ ]*\).*/\1/p')
    [ -n "$tls_lib" ] || tls_lib=$(nginx -V 2>&1 | sed -n 's/^built with \(OpenSSL [^ ]*\).*/\1/p')
    log "self-test PASS: $nginx_version, $tls_lib, profile $DK_PROFILE, group $group, cipher $cipher"
else
    log "self-test is OFF (DK_SELFTEST=off). This container has no proof of PQ key exchange."
fi

case $DK_GROUPS in
    */*) log "limit: classical fallback is ON (${DK_GROUPS#*/}): old clients connect with no PQ protection" ;;
esac

# -- Stay with nginx. A trapped signal interrupts `wait`; wait again until nginx ends.
rc=0
wait "$pid" || rc=$?
while kill -0 "$pid" 2>/dev/null; do
    rc=0
    wait "$pid" || rc=$?
done
exit "$rc"
