# shellcheck shell=sh
# The render step reads the list variables by name (SC2034). The entrypoint
# sets `pid` and the image values (SC2154).
# shellcheck disable=SC2034,SC2154
# The startup sequence for every proxy image (specs/01-pq-proxy-images.md).
# POSIX sh. The image entrypoint sets a few values, defines four functions,
# sources this file, and calls `dk_main`.
#
# The entrypoint sets:
#   SERVER         the proxy name: a key of the [servers] table in profiles.toml
#   CONF_NAME      the file name of the rendered config
#   MODES          the DK_MODE values that the proxy supports, for example "http tcp"
#   STOP_SIGNAL    the signal for a graceful stop of the proxy
#   RELOAD_SIGNAL  the signal for a reload; empty when the image has no reload
#   CHECK_FLAGS    more arguments for the self-test; empty for most images
#   UNIX_PREFIX    what the proxy writes before the path of a Unix socket backend
#   ACME           "yes" when the proxy has its own ACME client (DK_ACME=on)
# The entrypoint defines:
#   proxy_check FILE    validate a config file; non-zero on error
#   proxy_start FILE    start the proxy in the background; set `pid`
#   proxy_version       print the proxy version
#   tls_lib_version     print the TLS library and its version
#
# Sequence:
#   1. Check the variables. Render the config from the profile.
#   2. Validate the config with the proxy's own check command.
#   3. Start the proxy.
#   4. Run the self-test: real handshakes against the local listener.
#   5. If the self-test fails: print the reason, stop the proxy, exit non-zero.
#   6. Print one status line, and one line per active limit.
# Status lines go to stderr. Stdout carries the JSON access log only.

# The name prefix is a placeholder. Change it here for the rename task.
PREFIX=dk
PROBE=$PREFIX-probe
SHARE_DIR=/usr/share/$PREFIX
TEMPLATE_DIR=/etc/$PREFIX
RUN_DIR=/tmp/$PREFIX
METRICS_PORT=9145
DOCS_CERT="docs/certificates.md"

log() { printf '%s: %s\n' "$NAME" "$*" >&2; }
fail() {
    log "ERROR: $*"
    exit 1
}

# A value goes into the proxy config, so the set of characters is small.
# This stops config injection through a variable.
# The bracket expression has `]` first and no backslash: dash, BusyBox ash,
# and bash read that form in the same way.
safe() {
    case $2 in
        '' | *[!][A-Za-z0-9._:/@-]*) fail "$1 has a character that is not permitted: '$2'" ;;
    esac
}

one_of() { # NAME VALUE CHOICE...
    name=$1 value=$2
    shift 2
    for choice in "$@"; do
        [ "$value" = "$choice" ] && return 0
    done
    fail "$name must be one of: $*. It is '$value'."
}

# -- 1a. Check the variables. --------------------------------------------------
dk_settings() {
    NAME=$PREFIX-$SERVER
    DK_PROFILE=${DK_PROFILE:-compat}
    DK_LISTEN=${DK_LISTEN:-8443}
    DK_CERT=${DK_CERT:-/certs/tls.crt}
    DK_KEY=${DK_KEY:-/certs/tls.key}
    DK_SELFTEST=${DK_SELFTEST:-on}
    DK_BACKEND=${DK_BACKEND:-}
    DK_BACKEND_TLS=${DK_BACKEND_TLS:-off}
    DK_BACKEND_CA=${DK_BACKEND_CA:-/etc/ssl/certs/ca-certificates.crt}
    DK_METRICS=${DK_METRICS:-off}
    DK_MODE=${DK_MODE:-http}
    DK_CONFIG=${DK_CONFIG:-}
    DK_SERVICE=${DK_SERVICE:-$(cat /proc/sys/kernel/hostname 2>/dev/null || echo unknown)}

    DK_ACME=${DK_ACME:-off}
    one_of DK_ACME "$DK_ACME" on off
    one_of DK_SELFTEST "$DK_SELFTEST" on off
    one_of DK_BACKEND_TLS "$DK_BACKEND_TLS" off on verify
    one_of DK_METRICS "$DK_METRICS" on off
    one_of DK_MODE "$DK_MODE" http tcp
    case " $MODES " in
        *" $DK_MODE "*) ;;
        *) fail "DK_MODE=$DK_MODE is not available in $NAME. It supports: $MODES." ;;
    esac

    case $DK_LISTEN in
        '' | *[!0-9]*) fail "DK_LISTEN must be a port number: '$DK_LISTEN'" ;;
    esac
    if [ "$DK_LISTEN" -le 1024 ] || [ "$DK_LISTEN" -gt 65535 ]; then
        fail "DK_LISTEN must be from 1025 to 65535. The image runs as a non-root user."
    fi
    if [ "$DK_METRICS" = on ] && [ "$DK_LISTEN" -eq "$METRICS_PORT" ]; then
        fail "DK_LISTEN cannot be $METRICS_PORT when DK_METRICS is on. The metrics use that port."
    fi

    safe DK_PROFILE "$DK_PROFILE"
    safe DK_CERT "$DK_CERT"
    safe DK_KEY "$DK_KEY"
    case $DK_SERVICE in
        '' | *[!A-Za-z0-9._-]*) fail "DK_SERVICE has a character that is not permitted: '$DK_SERVICE'" ;;
    esac

    if [ -n "$DK_CONFIG" ]; then
        safe DK_CONFIG "$DK_CONFIG"
        [ -r "$DK_CONFIG" ] || fail "cannot read the config file $DK_CONFIG (DK_CONFIG)"
    else
        [ -n "$DK_BACKEND" ] || fail "DK_BACKEND is not set. Set it to the backend address, for example app:8080."
        safe DK_BACKEND "$DK_BACKEND"
        DK_BACKEND_UNIX=
        case $DK_BACKEND in
            unix:/*)
                # A Unix socket. Each proxy has its own prefix for the path.
                DK_BACKEND_UNIX=${DK_BACKEND#unix:}
                DK_BACKEND_ADDR=$UNIX_PREFIX$DK_BACKEND_UNIX
                DK_BACKEND_HOST=
                DK_BACKEND_PORT=
                [ "$DK_BACKEND_TLS" = off ] ||
                    fail "A Unix socket backend takes DK_BACKEND_TLS=off only. It is '$DK_BACKEND_TLS'."
                ;;
            unix:*) fail "DK_BACKEND=unix:<path> must be an absolute path. It is '$DK_BACKEND'." ;;
            */*) fail "DK_BACKEND must be host:port or unix:/path. It is '$DK_BACKEND'." ;;
            *)
                DK_BACKEND_ADDR=$DK_BACKEND
                DK_BACKEND_PORT=${DK_BACKEND##*:}
                DK_BACKEND_HOST=${DK_BACKEND%:*}
                case $DK_BACKEND_PORT in
                    '' | *[!0-9]*) fail "DK_BACKEND must be host:port or unix:/path. It is '$DK_BACKEND'." ;;
                esac
                if [ -z "$DK_BACKEND_HOST" ] || [ "$DK_BACKEND_HOST" = "$DK_BACKEND" ]; then
                    fail "DK_BACKEND must be host:port or unix:/path. It is '$DK_BACKEND'."
                fi
                # An IPv6 address has brackets in host:port form. The name alone has none.
                DK_BACKEND_HOST=${DK_BACKEND_HOST#\[}
                DK_BACKEND_HOST=${DK_BACKEND_HOST%\]}
                ;;
        esac
        if [ "$DK_BACKEND_TLS" = verify ]; then
            safe DK_BACKEND_CA "$DK_BACKEND_CA"
            [ -r "$DK_BACKEND_CA" ] || fail "cannot read the trust roots file $DK_BACKEND_CA (DK_BACKEND_CA)"
        fi
    fi

    if [ "$DK_ACME" = on ]; then
        dk_acme_settings
    else
        [ -r "$DK_CERT" ] || fail "cannot read the certificate file $DK_CERT (DK_CERT)"
        [ -r "$DK_KEY" ] || fail "cannot read the key file $DK_KEY (DK_KEY). The image runs as uid $(id -u)."
    fi
}

# DK_ACME=on: the proxy obtains its own certificate. Only an image with ACME=yes has this mode.
dk_acme_settings() {
    [ "${ACME:-no}" = yes ] ||
        fail "DK_ACME=on is not available in $NAME. Only $PREFIX-caddy has an ACME client. See the ACME sidecar example of $PREFIX-nginx."
    DK_DOMAIN=${DK_DOMAIN:-}
    DK_ACME_EMAIL=${DK_ACME_EMAIL:-}
    DK_ACME_SERVER=${DK_ACME_SERVER:-https://acme-v02.api.letsencrypt.org/directory}
    DK_ACME_CA_ROOT=${DK_ACME_CA_ROOT:-}
    DK_ACME_DIR=${DK_ACME_DIR:-/acme}
    DK_ACME_HTTP_PORT=${DK_ACME_HTTP_PORT:-8080}
    DK_ACME_WAIT=${DK_ACME_WAIT:-120}
    [ -n "$DK_DOMAIN" ] || fail "DK_ACME=on needs DK_DOMAIN: the DNS name of the certificate."
    [ -n "$DK_ACME_EMAIL" ] || fail "DK_ACME=on needs DK_ACME_EMAIL: the contact address for the CA."
    case $DK_DOMAIN in
        *[!A-Za-z0-9.-]*) fail "DK_DOMAIN has a character that is not permitted: '$DK_DOMAIN'" ;;
    esac
    safe DK_ACME_EMAIL "$DK_ACME_EMAIL"
    safe DK_ACME_SERVER "$DK_ACME_SERVER"
    safe DK_ACME_DIR "$DK_ACME_DIR"
    if [ -n "$DK_ACME_CA_ROOT" ]; then
        safe DK_ACME_CA_ROOT "$DK_ACME_CA_ROOT"
        [ -r "$DK_ACME_CA_ROOT" ] || fail "cannot read the ACME trust root $DK_ACME_CA_ROOT (DK_ACME_CA_ROOT)"
    fi
    case $DK_ACME_HTTP_PORT in
        '' | *[!0-9]*) fail "DK_ACME_HTTP_PORT must be from 1025 to 65535. It is '$DK_ACME_HTTP_PORT'." ;;
    esac
    if [ "$DK_ACME_HTTP_PORT" -le 1024 ] || [ "$DK_ACME_HTTP_PORT" -gt 65535 ]; then
        fail "DK_ACME_HTTP_PORT must be from 1025 to 65535. Map port 80 of the host to it."
    fi
    case $DK_ACME_WAIT in
        '' | *[!0-9]*) fail "DK_ACME_WAIT must be a number of seconds. It is '$DK_ACME_WAIT'." ;;
    esac
    # The account key and the certificates must stay after a restart: a public CA limits new certificates.
    if ! { [ -d "$DK_ACME_DIR" ] && [ -w "$DK_ACME_DIR" ]; }; then
        fail "cannot write to the ACME directory $DK_ACME_DIR (DK_ACME_DIR). Mount a volume there that uid $(id -u) can write."
    fi
}

# One list from profiles.toml, through the probe, in the spelling of this proxy.
profile_list() { # WHAT ARGS...
    what=$1
    shift
    "$PROBE" profile "$DK_PROFILE" --server "$SERVER" "$@" ||
        fail "cannot make the $what for the profile '$DK_PROFILE' on $NAME (see the line above)"
}

# -- 1b. The lists. The entrypoint and the templates hold no group list. ------
dk_lists() {
    # The first call also refuses a profile that this proxy cannot apply.
    DK_MIN_TLS=$("$PROBE" profile "$DK_PROFILE" --syntax min-tls) ||
        fail "cannot read the profile '$DK_PROFILE' (see the line above)"
    if [ "${DK_FALLBACK_GROUPS+set}" = set ] && [ -z "$DK_CONFIG" ]; then
        DK_GROUPS=$(profile_list "group list" --fallback-groups "$DK_FALLBACK_GROUPS")
        DK_CLASSICAL=$(profile_list "fallback list" --syntax classical --fallback-groups "$DK_FALLBACK_GROUPS")
    else
        DK_GROUPS=$(profile_list "group list")
        DK_CLASSICAL=$(profile_list "fallback list" --syntax classical)
    fi
    [ -n "$DK_GROUPS" ] || fail "the group list for the profile '$DK_PROFILE' is empty"
    DK_BACKEND_GROUPS=$(profile_list "backend group list" --first-tier)
    DK_CIPHERSUITES=$(profile_list "TLS 1.3 cipher suite list" --syntax ciphers-tls13)
    [ -n "$DK_CIPHERSUITES" ] || fail "the TLS 1.3 cipher suite list for the profile '$DK_PROFILE' is empty"
    DK_CIPHERS=$(profile_list "TLS 1.2 cipher list" --syntax ciphers-tls12)
    if [ "$DK_MIN_TLS" = 1.2 ] && [ -z "$DK_CIPHERS" ]; then
        fail "the TLS 1.2 cipher list for the profile '$DK_PROFILE' is empty"
    fi
    # The same lists with other separators, for configs that need them.
    DK_GROUPS_SPACE=$(printf '%s' "$DK_GROUPS" | sed 's/:/ /g')
    DK_GROUPS_COMMA=$(printf '%s' "$DK_GROUPS" | sed 's/:/, /g')
    DK_BACKEND_GROUPS_SPACE=$(printf '%s' "$DK_BACKEND_GROUPS" | sed 's/:/ /g')
    DK_BACKEND_GROUPS_COMMA=$(printf '%s' "$DK_BACKEND_GROUPS" | sed 's/:/, /g')
    DK_CIPHERS_SPACE=$(printf '%s' "$DK_CIPHERS" | sed 's/:/ /g')
    DK_CIPHERS_COMMA=$(printf '%s' "$DK_CIPHERS" | sed 's/:/, /g')
}

tag_on() {
    case $1 in
        http | tcp) [ "$DK_MODE" = "$1" ] ;;
        metrics) [ "$DK_METRICS" = on ] ;;
        btls) [ "$DK_BACKEND_TLS" != off ] ;;
        bverify) [ "$DK_BACKEND_TLS" = verify ] ;;
        bnoverify) [ "$DK_BACKEND_TLS" = on ] ;;
        bplain) [ "$DK_BACKEND_TLS" = off ] ;;
        acme) [ "$DK_ACME" = on ] ;;
        noacme) [ "$DK_ACME" = off ] ;;
        acmeroot) [ -n "${DK_ACME_CA_ROOT-}" ] ;;
        bunix) [ -n "${DK_BACKEND_UNIX-}" ] ;;
        bhost) [ -z "${DK_BACKEND_UNIX-}" ] ;;
        tls12) [ "$DK_MIN_TLS" = 1.2 ] ;;
        tls13only) [ "$DK_MIN_TLS" = 1.3 ] ;;
    esac
}

# -- 1c. Render. --------------------------------------------------------------
# A template line `@tag text` stays, without the tag, when the feature is on.
# The lines from `@begin tag` to `@end tag` stay when the feature is on.
# `${DK_NAME}` takes the value of the variable.
dk_render() { # TEMPLATE OUTPUT
    template=$1 output=$2
    [ -r "$template" ] || fail "cannot read the template $template"
    set --
    for tag in http tcp metrics acme noacme acmeroot btls bverify bnoverify bplain bunix bhost \
        tls12 tls13only; do
        if tag_on "$tag"; then
            set -- "$@" -e "/^@begin $tag\$/d" -e "/^@end $tag\$/d" -e "s|^@$tag ||"
        else
            set -- "$@" -e "/^@begin $tag\$/,/^@end $tag\$/d" -e "/^@$tag /d"
        fi
    done
    for var in DK_PROFILE DK_LISTEN DK_CERT DK_KEY DK_SERVICE DK_MODE METRICS_PORT RUN_DIR \
        DK_BACKEND DK_BACKEND_ADDR DK_BACKEND_UNIX DK_BACKEND_HOST DK_BACKEND_PORT DK_BACKEND_CA \
        DK_GROUPS DK_GROUPS_SPACE DK_GROUPS_COMMA \
        DK_BACKEND_GROUPS DK_BACKEND_GROUPS_SPACE DK_BACKEND_GROUPS_COMMA \
        DK_CIPHERSUITES DK_CIPHERS DK_CIPHERS_SPACE DK_CIPHERS_COMMA \
        DK_DOMAIN DK_ACME_EMAIL DK_ACME_SERVER DK_ACME_CA_ROOT DK_ACME_DIR DK_ACME_HTTP_PORT; do
        eval "value=\${$var-}"
        # shellcheck disable=SC1003  # a literal backslash
        case $value in
            *'|'* | *'&'* | *'\'*) fail "$var has a character that is not permitted: '$value'" ;;
        esac
        set -- "$@" -e "s|\${$var}|$value|g"
    done
    sed "$@" "$template" >"$output" || fail "cannot render $template"
    # shellcheck disable=SC2016  # the pattern is a literal `${NAME}`
    if grep -n -e '^@' -e '\${[A-Z_]*}' "$output" >&2; then
        fail "the template $template has a tag or a variable that the image does not know (see the lines above)"
    fi
}

stop_proxy() {
    kill -"$STOP_SIGNAL" "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

# -- 4. Self-test. Sets `group` and `cipher`. Returns non-zero on a failure.
run_selftest() {
    # Exit code 2 means "no handshake". Retry while the proxy opens the port; stop after 20 s.
    # With ACME the proxy has no certificate at first: use the domain as the
    # server name, and wait DK_ACME_WAIT seconds for the first certificate.
    wait_seconds=20
    sni=
    if [ "$DK_ACME" = on ] && [ -z "$DK_CONFIG" ]; then
        wait_seconds=$DK_ACME_WAIT
        sni="--sni $DK_DOMAIN"
    fi
    deadline=$(($(date +%s) + wait_seconds))
    while :; do
        rc=0
        # shellcheck disable=SC2086  # CHECK_FLAGS and sni hold zero or more arguments
        out=$("$PROBE" check "127.0.0.1:$DK_LISTEN" --profile "$DK_PROFILE" --timeout 5 $sni $CHECK_FLAGS 2>&1) || rc=$?
        [ "$rc" -ne 0 ] || break
        # Before its first certificate, an ACME proxy answers each handshake
        # with an alert. The probe reads that as a refusal (exit code 1), so
        # with ACME every failure is tried again until the time is over.
        [ "$rc" -eq 2 ] || [ -n "$sni" ] || break
        kill -0 "$pid" 2>/dev/null || break
        [ "$(date +%s)" -lt "$deadline" ] || break
        sleep 0.5
    done
    if [ "$rc" -ne 0 ] && [ -n "$sni" ] && ! printf '%s\n' "$out" | grep -q '^negotiated_group: [A-Za-z]'; then
        log "self-test FAILED: $SERVER served no certificate for $DK_DOMAIN in $wait_seconds seconds. Read the ACME messages above. This container stops now."
        printf '%s\n' "$out" | while IFS= read -r line; do log "  $line"; done
        return 1
    fi
    if [ "$rc" -ne 0 ]; then
        log "self-test FAILED (probe exit code $rc). This container cannot prove PQ key exchange. It stops now."
        printf '%s\n' "$out" | while IFS= read -r line; do log "  $line"; done
        return 1
    fi
    group=$(printf '%s\n' "$out" | sed -n 's/^negotiated_group: //p' | head -n 1)
    cipher=$(printf '%s\n' "$out" | sed -n 's/^cipher_suite: //p' | head -n 1)
    if [ -z "$group" ]; then
        log "self-test FAILED: the probe passed but printed no group. It stops now."
        return 1
    fi
    return 0
}

# -- 6. One line per active limit.
print_limits() {
    if [ -z "$DK_CONFIG" ] && [ -n "$DK_CLASSICAL" ]; then
        log "limit: classical fallback is ON ($DK_CLASSICAL): old clients connect with no PQ protection"
    fi
    case $CHECK_FLAGS in
        *--allow-aes128-tls13*)
            log "limit: $NAME accepts TLS_AES_128_GCM_SHA256 in TLS 1.3, and no setting changes that. For the full cipher policy, use $PREFIX-nginx or $PREFIX-haproxy."
            ;;
    esac
    if [ "$DK_SELFTEST" = on ] && printf '%s\n' "$out" | grep -q '^cert_strength: weak$'; then
        key=$(printf '%s\n' "$out" | sed -n 's/^cert_key_algorithm: \(.*\) (.*/\1/p' | head -n 1)
        bits=$(printf '%s\n' "$out" | sed -n 's/^cert_key_bits: //p' | head -n 1)
        signature=$(printf '%s\n' "$out" | sed -n 's/^cert_signature_algorithm: \(.*\) (.*/\1/p' | head -n 1)
        log "limit: the certificate is weak (key: $key, $bits bits; signature: $signature). See $DOCS_CERT."
    fi
}

# A reload keeps the rendered config and reads the certificate files again.
do_reload() {
    if [ -z "$RELOAD_SIGNAL" ]; then
        log "SIGHUP: $NAME has no reload. Restart the container."
        return 0
    fi
    if ! proxy_check "$CONF"; then
        log "reload REFUSED: the proxy does not accept the config or the certificate. The old state stays."
        return 0
    fi
    log "reload: SIGHUP received"
    kill -"$RELOAD_SIGNAL" "$pid" 2>/dev/null || true
    [ "$DK_SELFTEST" = on ] || return 0
    sleep 1
    if run_selftest; then
        log "self-test PASS after the reload: profile $DK_PROFILE, group $group, cipher $cipher"
    else
        stop_proxy
        exit 1
    fi
}

dk_main() {
    CHECK_FLAGS=${CHECK_FLAGS:-}
    RELOAD_SIGNAL=${RELOAD_SIGNAL:-}
    dk_settings
    dk_lists
    mkdir -p "$RUN_DIR"

    if [ -n "$DK_CONFIG" ]; then
        CONF=$DK_CONFIG
        log "DK_CONFIG is set: $NAME uses your config file $CONF. It ignores DK_BACKEND, DK_BACKEND_TLS, DK_MODE, DK_METRICS, and DK_FALLBACK_GROUPS."
    else
        CONF=$RUN_DIR/$CONF_NAME
        dk_render "$TEMPLATE_DIR/$CONF_NAME.template" "$CONF"
    fi

    # -- 2. Check.
    proxy_check "$CONF" || fail "$SERVER refused the config $CONF"

    # -- 3. Start.
    proxy_start "$CONF"
    if [ "$DK_ACME" = on ] && [ -z "$DK_CONFIG" ]; then
        log "ACME is ON: $SERVER obtains the certificate for $DK_DOMAIN from $DK_ACME_SERVER. The image waits up to $DK_ACME_WAIT seconds for it."
        if ! grep -q " $DK_ACME_DIR " /proc/mounts 2>/dev/null; then
            log "limit: the ACME directory $DK_ACME_DIR is not a volume. Each new container asks the CA for a new certificate, and a public CA limits that. Mount a volume at $DK_ACME_DIR."
        fi
    fi
    reload=0
    trap 'kill -"$STOP_SIGNAL" "$pid" 2>/dev/null || true' TERM QUIT INT
    trap 'reload=1' HUP

    # -- 4 and 5. Self-test; fail closed.
    out=
    if [ "$DK_SELFTEST" = on ]; then
        if ! run_selftest; then
            stop_proxy
            exit 1
        fi
        log "self-test PASS: $(proxy_version), $(tls_lib_version), profile $DK_PROFILE, group $group, cipher $cipher"
    else
        log "self-test is OFF (DK_SELFTEST=off). This container has no proof of PQ key exchange."
    fi
    print_limits

    # -- Stay with the proxy. A trapped signal interrupts `wait`; wait again until the proxy ends.
    # A SIGHUP that arrives during a reload stays in `reload`; the inner loop takes it.
    rc=0
    while :; do
        while [ "$reload" -eq 1 ]; do
            reload=0
            do_reload
        done
        rc=0
        wait "$pid" || rc=$?
        kill -0 "$pid" 2>/dev/null || break
    done
    exit "$rc"
}
