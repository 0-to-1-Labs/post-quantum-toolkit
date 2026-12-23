# shellcheck shell=sh
# The render step reads the list variables by name (SC2034). The entrypoint
# sets `pid` and the image values (SC2154).
# shellcheck disable=SC2034,SC2154
# The startup sequence for every proxy image (specs/01-pq-proxy-images.md).
# POSIX sh. The image entrypoint sets a few values, defines four functions,
# sources this file, and calls `pqtk_main`.
#
# The entrypoint sets:
#   SERVER         the proxy name: a key of the [servers] table in profiles.toml
#   CONF_NAME      the file name of the rendered config
#   MODES          the PQTK_MODE values that the proxy supports, for example "http tcp"
#   STOP_SIGNAL    the signal for a graceful stop of the proxy
#   RELOAD_SIGNAL  the signal for a reload; empty when the image has no reload
#   CHECK_FLAGS    more arguments for the self-test; empty for most images
#   UNIX_PREFIX    what the proxy writes before the path of a Unix socket backend
#   ACME           "yes" when the proxy has its own ACME client (PQTK_ACME=on)
#   LOG_FILE       "yes" when the proxy can write the access log to a file also
# The entrypoint defines:
#   proxy_check FILE    validate a config file; non-zero on error
#   proxy_start FILE    start the proxy in the background; set `pid`
#   proxy_version       print the proxy version
#   tls_lib_version     print the TLS library and its version
#   fips_canary FILE GROUP   (FIPS variants) write a small config that uses GROUP
#
# Sequence:
#   1. Check the variables. Render the config from the profile.
#   2. Validate the config with the proxy's own check command.
#   3. Start the proxy.
#   4. Run the self-test: real handshakes against the local listener.
#   5. If the self-test fails: print the reason, stop the proxy, exit non-zero.
#   6. Print one status line, and one line per active limit.
# Status lines go to stderr. Stdout carries the JSON access log only.

# The name prefix: Post Quantum Toolkit.
PREFIX=pqtk
PROBE=$PREFIX-probe
SHARE_DIR=/usr/share/$PREFIX
TEMPLATE_DIR=/etc/$PREFIX
RUN_DIR=/tmp/$PREFIX
METRICS_PORT=9145
DOCS_CERT="docs/certificates.md"
# A FIPS variant holds this file: the version of the FIPS module, then the SHA-256 of fips.so.
FIPS_MARK=$SHARE_DIR/fips-module
FIPS_CONF=$TEMPLATE_DIR/openssl-fips.cnf
FIPS_CERT=5586
FIPS_TEXT=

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
pqtk_settings() {
    NAME=$PREFIX-$SERVER
    # The default is pq-required (IMG-R36). `compat` is an explicit choice of the user.
    PROFILE_IS_DEFAULT=no
    [ -n "${PQTK_PROFILE:-}" ] || PROFILE_IS_DEFAULT=yes
    PQTK_PROFILE=${PQTK_PROFILE:-pq-required}
    PQTK_LISTEN=${PQTK_LISTEN:-8443}
    PQTK_CERT=${PQTK_CERT:-/certs/tls.crt}
    PQTK_KEY=${PQTK_KEY:-/certs/tls.key}
    PQTK_SECOND_CERT=${PQTK_SECOND_CERT:-}
    PQTK_SECOND_KEY=${PQTK_SECOND_KEY:-}
    PQTK_SELFTEST=${PQTK_SELFTEST:-on}
    PQTK_BACKEND=${PQTK_BACKEND:-}
    PQTK_BACKEND_TLS=${PQTK_BACKEND_TLS:-off}
    PQTK_BACKEND_CA=${PQTK_BACKEND_CA:-/etc/ssl/certs/ca-certificates.crt}
    PQTK_METRICS=${PQTK_METRICS:-off}
    PQTK_MODE=${PQTK_MODE:-http}
    PQTK_ALPN=${PQTK_ALPN:-}
    PQTK_CONFIG=${PQTK_CONFIG:-}
    PQTK_SERVICE=${PQTK_SERVICE:-$(cat /proc/sys/kernel/hostname 2>/dev/null || echo unknown)}

    PQTK_ACCESS_LOG_FILE=${PQTK_ACCESS_LOG_FILE:-}
    if [ -n "$PQTK_ACCESS_LOG_FILE" ]; then
        [ "${LOG_FILE:-no}" = yes ] ||
            fail "PQTK_ACCESS_LOG_FILE is not available in $NAME: the proxy cannot write a log file. Read the container output in place of a file."
        safe PQTK_ACCESS_LOG_FILE "$PQTK_ACCESS_LOG_FILE"
        case $PQTK_ACCESS_LOG_FILE in
            /*) ;;
            *) fail "PQTK_ACCESS_LOG_FILE must be an absolute path. It is '$PQTK_ACCESS_LOG_FILE'." ;;
        esac
        log_dir=${PQTK_ACCESS_LOG_FILE%/*}
        if ! { [ -d "${log_dir:-/}" ] && [ -w "${log_dir:-/}" ]; }; then
            fail "cannot write to the directory of PQTK_ACCESS_LOG_FILE ($PQTK_ACCESS_LOG_FILE). Mount a volume there that uid $(id -u) can write."
        fi
    fi
    PQTK_ACME=${PQTK_ACME:-off}
    one_of PQTK_ACME "$PQTK_ACME" on off
    one_of PQTK_SELFTEST "$PQTK_SELFTEST" on off
    one_of PQTK_BACKEND_TLS "$PQTK_BACKEND_TLS" off on verify local
    one_of PQTK_METRICS "$PQTK_METRICS" on off
    one_of PQTK_MODE "$PQTK_MODE" http tcp
    case " $MODES " in
        *" $PQTK_MODE "*) ;;
        *) fail "PQTK_MODE=$PQTK_MODE is not available in $NAME. It supports: $MODES." ;;
    esac
    # ALPN (IMG-R43, IMG-R44). The http mode offers h2 and http/1.1 itself. The tcp mode
    # offers the protocols of PQTK_ALPN, for a client that needs one (for example libpq).
    if [ -n "$PQTK_ALPN" ]; then
        [ "$PQTK_MODE" = tcp ] ||
            fail "PQTK_ALPN is for PQTK_MODE=tcp only. In the http mode the image offers h2 and http/1.1."
        case $PQTK_ALPN in
            *[!A-Za-z0-9._/,-]* | ,* | *, | *,,*)
                fail "PQTK_ALPN must be a list of protocol names with commas, for example 'postgresql'. It is '$PQTK_ALPN'."
                ;;
        esac
    fi
    PQTK_ALPN_SPACE=$(printf '%s' "$PQTK_ALPN" | tr ',' ' ')
    # The `alpn` words of an HAProxy `bind` line, with a space in front, or nothing.
    case $PQTK_MODE in
        http) PQTK_BIND_ALPN=' alpn h2,http/1.1' ;;
        *) PQTK_BIND_ALPN=${PQTK_ALPN:+ alpn $PQTK_ALPN} ;;
    esac

    case $PQTK_LISTEN in
        '' | *[!0-9]*) fail "PQTK_LISTEN must be a port number: '$PQTK_LISTEN'" ;;
    esac
    if [ "$PQTK_LISTEN" -le 1024 ] || [ "$PQTK_LISTEN" -gt 65535 ]; then
        fail "PQTK_LISTEN must be from 1025 to 65535. The image runs as a non-root user."
    fi
    if [ "$PQTK_METRICS" = on ] && [ "$PQTK_LISTEN" -eq "$METRICS_PORT" ]; then
        fail "PQTK_LISTEN cannot be $METRICS_PORT when PQTK_METRICS is on. The metrics use that port."
    fi

    safe PQTK_PROFILE "$PQTK_PROFILE"
    safe PQTK_CERT "$PQTK_CERT"
    safe PQTK_KEY "$PQTK_KEY"
    case $PQTK_SERVICE in
        '' | *[!A-Za-z0-9._-]*) fail "PQTK_SERVICE has a character that is not permitted: '$PQTK_SERVICE'" ;;
    esac

    if [ -n "$PQTK_CONFIG" ]; then
        safe PQTK_CONFIG "$PQTK_CONFIG"
        [ -r "$PQTK_CONFIG" ] || fail "cannot read the config file $PQTK_CONFIG (PQTK_CONFIG)"
    else
        [ -n "$PQTK_BACKEND" ] || fail "PQTK_BACKEND is not set. Set it to the backend address, for example app:8080."
        safe PQTK_BACKEND "$PQTK_BACKEND"
        PQTK_BACKEND_UNIX=
        case $PQTK_BACKEND in
            unix:/*)
                # A Unix socket. Each proxy has its own prefix for the path.
                PQTK_BACKEND_UNIX=${PQTK_BACKEND#unix:}
                PQTK_BACKEND_ADDR=$UNIX_PREFIX$PQTK_BACKEND_UNIX
                PQTK_BACKEND_HOST=
                PQTK_BACKEND_PORT=
                [ "$PQTK_BACKEND_TLS" = off ] ||
                    fail "A Unix socket backend takes PQTK_BACKEND_TLS=off only. It is '$PQTK_BACKEND_TLS'."
                ;;
            unix:*) fail "PQTK_BACKEND=unix:<path> must be an absolute path. It is '$PQTK_BACKEND'." ;;
            */*) fail "PQTK_BACKEND must be host:port or unix:/path. It is '$PQTK_BACKEND'." ;;
            *)
                PQTK_BACKEND_ADDR=$PQTK_BACKEND
                PQTK_BACKEND_PORT=${PQTK_BACKEND##*:}
                PQTK_BACKEND_HOST=${PQTK_BACKEND%:*}
                case $PQTK_BACKEND_PORT in
                    '' | *[!0-9]*) fail "PQTK_BACKEND must be host:port or unix:/path. It is '$PQTK_BACKEND'." ;;
                esac
                if [ -z "$PQTK_BACKEND_HOST" ] || [ "$PQTK_BACKEND_HOST" = "$PQTK_BACKEND" ]; then
                    fail "PQTK_BACKEND must be host:port or unix:/path. It is '$PQTK_BACKEND'."
                fi
                # An IPv6 address has brackets in host:port form. The name alone has none.
                PQTK_BACKEND_HOST=${PQTK_BACKEND_HOST#\[}
                PQTK_BACKEND_HOST=${PQTK_BACKEND_HOST%\]}
                ;;
        esac
        # `local` (IMG-R45): classical TLS with no certificate check, and only to the
        # loopback address. That traffic does not leave the host or the pod.
        if [ "$PQTK_BACKEND_TLS" = local ]; then
            case $PQTK_BACKEND_HOST in
                127.0.0.1 | ::1 | localhost) ;;
                *) fail "PQTK_BACKEND_TLS=local is for a backend at 127.0.0.1, ::1, or localhost only. The backend is '$PQTK_BACKEND_HOST'. For another host, use on or verify: that hop needs a hybrid group." ;;
            esac
        fi
        if [ "$PQTK_BACKEND_TLS" = verify ]; then
            safe PQTK_BACKEND_CA "$PQTK_BACKEND_CA"
            [ -r "$PQTK_BACKEND_CA" ] || fail "cannot read the trust roots file $PQTK_BACKEND_CA (PQTK_BACKEND_CA)"
        fi
    fi

    if [ "$PQTK_ACME" = on ]; then
        pqtk_acme_settings
    else
        [ -r "$PQTK_CERT" ] || fail "cannot read the certificate file $PQTK_CERT (PQTK_CERT)"
        [ -r "$PQTK_KEY" ] || fail "cannot read the key file $PQTK_KEY (PQTK_KEY). The image runs as uid $(id -u)."
    fi
    pqtk_second_settings
}

# A second certificate on the listener, for the move from a classical private PKI
# (specs/08, Part 3; IMG-R40). Only an image with SECOND_CERT=yes has this setting.
pqtk_second_settings() {
    [ -n "$PQTK_SECOND_CERT$PQTK_SECOND_KEY" ] || return 0
    if [ -n "$PQTK_CONFIG" ]; then
        fail "PQTK_SECOND_CERT has no effect with PQTK_CONFIG. Put the second certificate into your config file."
    fi
    if [ "${SECOND_CERT:-no}" != yes ]; then
        fail "PQTK_SECOND_CERT is not available in $NAME. See the docs: private-pki.md, \"Move from a classical PKI\"."
    fi
    [ "$PQTK_ACME" = off ] || fail "PQTK_SECOND_CERT cannot work with PQTK_ACME=on."
    if [ -z "$PQTK_SECOND_CERT" ] || [ -z "$PQTK_SECOND_KEY" ]; then
        fail "PQTK_SECOND_CERT and PQTK_SECOND_KEY go together. Set both, or none."
    fi
    safe PQTK_SECOND_CERT "$PQTK_SECOND_CERT"
    safe PQTK_SECOND_KEY "$PQTK_SECOND_KEY"
    [ -r "$PQTK_SECOND_CERT" ] || fail "cannot read the certificate file $PQTK_SECOND_CERT (PQTK_SECOND_CERT)"
    [ -r "$PQTK_SECOND_KEY" ] || fail "cannot read the key file $PQTK_SECOND_KEY (PQTK_SECOND_KEY). The image runs as uid $(id -u)."
}

# PQTK_ACME=on: the proxy obtains its own certificate. Only an image with ACME=yes has this mode.
pqtk_acme_settings() {
    [ "${ACME:-no}" = yes ] ||
        fail "PQTK_ACME=on is not available in $NAME. Only $PREFIX-caddy has an ACME client. See the ACME sidecar example of $PREFIX-nginx."
    PQTK_DOMAIN=${PQTK_DOMAIN:-}
    PQTK_ACME_EMAIL=${PQTK_ACME_EMAIL:-}
    PQTK_ACME_SERVER=${PQTK_ACME_SERVER:-https://acme-v02.api.letsencrypt.org/directory}
    PQTK_ACME_CA_ROOT=${PQTK_ACME_CA_ROOT:-}
    PQTK_ACME_DIR=${PQTK_ACME_DIR:-/acme}
    PQTK_ACME_HTTP_PORT=${PQTK_ACME_HTTP_PORT:-8080}
    PQTK_ACME_WAIT=${PQTK_ACME_WAIT:-120}
    [ -n "$PQTK_DOMAIN" ] || fail "PQTK_ACME=on needs PQTK_DOMAIN: the DNS name of the certificate."
    [ -n "$PQTK_ACME_EMAIL" ] || fail "PQTK_ACME=on needs PQTK_ACME_EMAIL: the contact address for the CA."
    case $PQTK_DOMAIN in
        *[!A-Za-z0-9.-]*) fail "PQTK_DOMAIN has a character that is not permitted: '$PQTK_DOMAIN'" ;;
    esac
    safe PQTK_ACME_EMAIL "$PQTK_ACME_EMAIL"
    safe PQTK_ACME_SERVER "$PQTK_ACME_SERVER"
    safe PQTK_ACME_DIR "$PQTK_ACME_DIR"
    if [ -n "$PQTK_ACME_CA_ROOT" ]; then
        safe PQTK_ACME_CA_ROOT "$PQTK_ACME_CA_ROOT"
        [ -r "$PQTK_ACME_CA_ROOT" ] || fail "cannot read the ACME trust root $PQTK_ACME_CA_ROOT (PQTK_ACME_CA_ROOT)"
    fi
    case $PQTK_ACME_HTTP_PORT in
        '' | *[!0-9]*) fail "PQTK_ACME_HTTP_PORT must be from 1025 to 65535. It is '$PQTK_ACME_HTTP_PORT'." ;;
    esac
    if [ "$PQTK_ACME_HTTP_PORT" -le 1024 ] || [ "$PQTK_ACME_HTTP_PORT" -gt 65535 ]; then
        fail "PQTK_ACME_HTTP_PORT must be from 1025 to 65535. Map port 80 of the host to it."
    fi
    case $PQTK_ACME_WAIT in
        '' | *[!0-9]*) fail "PQTK_ACME_WAIT must be a number of seconds. It is '$PQTK_ACME_WAIT'." ;;
    esac
    # The account key and the certificates must stay after a restart: a public CA limits new certificates.
    if ! { [ -d "$PQTK_ACME_DIR" ] && [ -w "$PQTK_ACME_DIR" ]; }; then
        fail "cannot write to the ACME directory $PQTK_ACME_DIR (PQTK_ACME_DIR). Mount a volume there that uid $(id -u) can write."
    fi
}

# One list from profiles.toml, through the probe, in the spelling of this proxy.
profile_list() { # WHAT ARGS...
    what=$1
    shift
    "$PROBE" profile "$PQTK_PROFILE" --server "$SERVER" "$@" ||
        fail "cannot make the $what for the profile '$PQTK_PROFILE' on $NAME (see the line above)"
}

# -- 1b. The lists. The entrypoint and the templates hold no group list. ------
pqtk_lists() {
    # The first call also refuses a profile that this proxy cannot apply.
    PQTK_MIN_TLS=$("$PROBE" profile "$PQTK_PROFILE" --syntax min-tls) ||
        fail "cannot read the profile '$PQTK_PROFILE' (see the line above)"
    if [ "${PQTK_FALLBACK_GROUPS+set}" = set ] && [ -z "$PQTK_CONFIG" ]; then
        PQTK_GROUPS=$(profile_list "group list" --fallback-groups "$PQTK_FALLBACK_GROUPS")
        PQTK_CLASSICAL=$(profile_list "fallback list" --syntax classical --fallback-groups "$PQTK_FALLBACK_GROUPS")
    else
        PQTK_GROUPS=$(profile_list "group list")
        PQTK_CLASSICAL=$(profile_list "fallback list" --syntax classical)
    fi
    [ -n "$PQTK_GROUPS" ] || fail "the group list for the profile '$PQTK_PROFILE' is empty"
    PQTK_BACKEND_GROUPS=$(profile_list "backend group list" --first-tier)
    # Empty for a proxy that offers ML-DSA to a backend with no setting (IMG-R39).
    PQTK_BACKEND_SIGALGS=$(profile_list "backend signature algorithm list" --syntax backend-sigalgs)
    PQTK_CIPHERSUITES=$(profile_list "TLS 1.3 cipher suite list" --syntax ciphers-tls13)
    [ -n "$PQTK_CIPHERSUITES" ] || fail "the TLS 1.3 cipher suite list for the profile '$PQTK_PROFILE' is empty"
    PQTK_CIPHERS=$(profile_list "TLS 1.2 cipher list" --syntax ciphers-tls12)
    if [ "$PQTK_MIN_TLS" = 1.2 ] && [ -z "$PQTK_CIPHERS" ]; then
        fail "the TLS 1.2 cipher list for the profile '$PQTK_PROFILE' is empty"
    fi
    # The same lists with other separators, for configs that need them.
    PQTK_GROUPS_SPACE=$(printf '%s' "$PQTK_GROUPS" | sed 's/:/ /g')
    PQTK_GROUPS_COMMA=$(printf '%s' "$PQTK_GROUPS" | sed 's/:/, /g')
    PQTK_BACKEND_GROUPS_SPACE=$(printf '%s' "$PQTK_BACKEND_GROUPS" | sed 's/:/ /g')
    PQTK_BACKEND_GROUPS_COMMA=$(printf '%s' "$PQTK_BACKEND_GROUPS" | sed 's/:/, /g')
    PQTK_BACKEND_SIGALGS_COMMA=$(printf '%s' "$PQTK_BACKEND_SIGALGS" | sed 's/:/, /g')
    PQTK_CIPHERS_SPACE=$(printf '%s' "$PQTK_CIPHERS" | sed 's/:/ /g')
    PQTK_CIPHERS_COMMA=$(printf '%s' "$PQTK_CIPHERS" | sed 's/:/, /g')
}

# -- FIPS variant (IMG-R20, IMG-R33, IMG-R34). ----------------------------------
# Install the module, turn FIPS mode on for every later OpenSSL process, and
# prove that the proxy refuses a group that the module does not allow.
pqtk_fips() {
    [ -f "$FIPS_MARK" ] || return 0
    if [ -n "${OPENSSL_CONF:-}" ] && [ "$OPENSSL_CONF" != "$FIPS_CONF" ]; then
        log "OPENSSL_CONF is set to $OPENSSL_CONF. The FIPS variant replaces it with $FIPS_CONF."
    fi
    if [ -z "$PQTK_CONFIG" ]; then
        for g in $(printf '%s' "$PQTK_GROUPS" | tr ':/' '  '); do
            case $g in
                [Xx]25519 | [Xx]448)
                    fail "the FIPS module does not allow the group $g. Remove it from PQTK_FALLBACK_GROUPS."
                    ;;
            esac
        done
    fi
    modules=$(OPENSSL_CONF=/dev/null openssl version -m | cut -d '"' -f 2)
    fips_version=$(sed -n 1p "$FIPS_MARK")
    if [ "$(sha256sum "$modules/fips.so" | cut -d ' ' -f 1)" != "$(sed -n 2p "$FIPS_MARK")" ]; then
        fail "the FIPS module file $modules/fips.so differs from the file of the image build. This container stops now."
    fi
    if ! OPENSSL_CONF=/dev/null openssl fipsinstall -pedantic -quiet \
        -module "$modules/fips.so" -out "$RUN_DIR/fipsmodule.cnf" >&2; then
        fail "the install step of the FIPS module failed: the integrity check or a self-test of $modules/fips.so. This container stops now."
    fi
    export OPENSSL_CONF="$FIPS_CONF"
    providers=$(openssl list -providers 2>&1) || fail "OpenSSL cannot load the FIPS module: $providers"
    version=$(printf '%s\n' "$providers" | sed -n '/name: OpenSSL FIPS Provider/{n;s/^ *version: //p;}')
    [ -n "$version" ] || fail "the OpenSSL FIPS Provider is not active"
    [ "$version" = "$fips_version" ] ||
        fail "the FIPS module has the version $version; this image holds the version $fips_version"
    if printf '%s\n' "$providers" | grep -q 'OpenSSL Default Provider'; then
        fail "the OpenSSL default provider is active. $SERVER is not in FIPS mode."
    fi
    # The canary. The proxy itself must accept an approved group and refuse standalone X25519.
    fips_canary "$RUN_DIR/canary.conf" secp384r1
    proxy_check "$RUN_DIR/canary.conf" ||
        fail "the FIPS canary failed: $SERVER refused a config with the group secp384r1"
    fips_canary "$RUN_DIR/canary.conf" X25519
    if proxy_check "$RUN_DIR/canary.conf" 2>/dev/null; then
        fail "the FIPS canary failed: $SERVER accepted the group X25519, so it is not in FIPS mode"
    fi
    rm -f "$RUN_DIR/canary.conf"
    FIPS_TEXT=", OpenSSL FIPS Provider $version in FIPS mode"
}

tag_on() {
    case $1 in
        http | tcp) [ "$PQTK_MODE" = "$1" ] ;;
        metrics) [ "$PQTK_METRICS" = on ] ;;
        btls) [ "$PQTK_BACKEND_TLS" != off ] ;;
        bverify) [ "$PQTK_BACKEND_TLS" = verify ] ;;
        bnoverify) [ "$PQTK_BACKEND_TLS" = on ] ;;
        bpq) [ "$PQTK_BACKEND_TLS" = on ] || [ "$PQTK_BACKEND_TLS" = verify ] ;;
        blocal) [ "$PQTK_BACKEND_TLS" = local ] ;;
        bplain) [ "$PQTK_BACKEND_TLS" = off ] ;;
        logfile) [ -n "$PQTK_ACCESS_LOG_FILE" ] ;;
        certsig) [ -n "${PQTK_CERT_SIG-}" ] ;;
        dual) [ -n "$PQTK_SECOND_CERT" ] ;;
        single) [ -z "$PQTK_SECOND_CERT" ] ;;
        acme) [ "$PQTK_ACME" = on ] ;;
        noacme) [ "$PQTK_ACME" = off ] ;;
        acmeroot) [ -n "${PQTK_ACME_CA_ROOT-}" ] ;;
        bunix) [ -n "${PQTK_BACKEND_UNIX-}" ] ;;
        bhost) [ -z "${PQTK_BACKEND_UNIX-}" ] ;;
        alpn) [ -n "$PQTK_ALPN" ] ;;
        tls12) [ "$PQTK_MIN_TLS" = 1.2 ] ;;
        tls13only) [ "$PQTK_MIN_TLS" = 1.3 ] ;;
    esac
}

# -- 1c. Render. --------------------------------------------------------------
# A template line `@tag text` stays, without the tag, when the feature is on.
# The lines from `@begin tag` to `@end tag` stay when the feature is on.
# `${PQTK_NAME}` takes the value of the variable.
pqtk_render() { # TEMPLATE OUTPUT
    template=$1 output=$2
    [ -r "$template" ] || fail "cannot read the template $template"
    set --
    for tag in http tcp metrics logfile certsig dual single acme noacme acmeroot btls bverify bnoverify bpq blocal bplain bunix bhost \
        alpn tls12 tls13only; do
        if tag_on "$tag"; then
            set -- "$@" -e "/^@begin $tag\$/d" -e "/^@end $tag\$/d" -e "s|^@$tag ||"
        else
            set -- "$@" -e "/^@begin $tag\$/,/^@end $tag\$/d" -e "/^@$tag /d"
        fi
    done
    for var in PQTK_PROFILE PQTK_LISTEN PQTK_CERT PQTK_KEY PQTK_SECOND_CERT PQTK_SECOND_KEY \
        PQTK_CERT_SIG_PQ PQTK_CERT_SIG_CLASSICAL PQTK_CERT_SERIAL_PQ PQTK_CERT_SERIAL_CLASSICAL \
        PQTK_PQ_CERT PQTK_PQ_KEY PQTK_CLASSICAL_CERT PQTK_CLASSICAL_KEY PQTK_SERVICE PQTK_MODE METRICS_PORT RUN_DIR \
        PQTK_BACKEND PQTK_BACKEND_ADDR PQTK_BACKEND_UNIX PQTK_BACKEND_HOST PQTK_BACKEND_PORT PQTK_BACKEND_CA \
        PQTK_GROUPS PQTK_GROUPS_SPACE PQTK_GROUPS_COMMA \
        PQTK_BACKEND_GROUPS PQTK_BACKEND_GROUPS_SPACE PQTK_BACKEND_GROUPS_COMMA \
        PQTK_BACKEND_SIGALGS PQTK_BACKEND_SIGALGS_COMMA \
        PQTK_CIPHERSUITES PQTK_CIPHERS PQTK_CIPHERS_SPACE PQTK_CIPHERS_COMMA \
        PQTK_ALPN PQTK_ALPN_SPACE PQTK_BIND_ALPN \
        PQTK_ACCESS_LOG_FILE PQTK_CERT_SIG PQTK_DOMAIN PQTK_ACME_EMAIL PQTK_ACME_SERVER PQTK_ACME_CA_ROOT PQTK_ACME_DIR PQTK_ACME_HTTP_PORT; do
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

# One fact of a certificate file, from `pqtk-probe cert`: the text and the class.
# Empty when the probe cannot read the file; the caller checks that.
cert_fact() { # FILE FIELD
    "$PROBE" cert "$1" | sed -n "s/^$2: \\(.*\\) (\\(.*\\))\$/\\1 \\2/p"
}

# The signature algorithm of the certificate file, for the `tls_cert_sig` log
# field. Empty with ACME: no file then.
# With two certificates, the field must be true for each connection (IMG-R41):
# the proxy sets it from a value of the connection (DUAL_LOG_VALUE of the
# entrypoint), or the field is absent.
read_cert_sig() {
    PQTK_CERT_SIG=
    PQTK_CERT_SIG_PQ='' PQTK_CERT_SIG_CLASSICAL='' PQTK_CERT_SERIAL_PQ='' PQTK_CERT_SERIAL_CLASSICAL=''
    PQTK_PQ_CERT='' PQTK_PQ_KEY='' PQTK_CLASSICAL_CERT='' PQTK_CLASSICAL_KEY=''
    [ "$PQTK_ACME" = off ] || return 0
    fact=$(cert_fact "$PQTK_CERT" cert_signature_algorithm)
    PQTK_CERT_SIG=${fact% *}
    case $PQTK_CERT_SIG in
        '' | *[!A-Za-z0-9._-]*) fail "the certificate file $PQTK_CERT has no signature algorithm that the probe can read" ;;
    esac
    [ -n "$PQTK_SECOND_CERT" ] || return 0

    fact=$(cert_fact "$PQTK_SECOND_CERT" cert_signature_algorithm)
    second_sig=${fact% *}
    case $second_sig in
        '' | *[!A-Za-z0-9._-]*) fail "the certificate file $PQTK_SECOND_CERT has no signature algorithm that the probe can read" ;;
    esac
    # The proxy selects by the key of the certificate. One key must be PQ, the other classical.
    fact=$(cert_fact "$PQTK_CERT" cert_key_algorithm)
    first_class=${fact##* }
    fact=$(cert_fact "$PQTK_SECOND_CERT" cert_key_algorithm)
    second_class=${fact##* }
    case $first_class/$second_class in
        pq/classical)
            pq_file=$PQTK_CERT classical_file=$PQTK_SECOND_CERT
            PQTK_PQ_KEY=$PQTK_KEY PQTK_CLASSICAL_KEY=$PQTK_SECOND_KEY
            PQTK_CERT_SIG_PQ=$PQTK_CERT_SIG PQTK_CERT_SIG_CLASSICAL=$second_sig
            ;;
        classical/pq)
            # The PQ certificate is always the first one in the config. Caddy gives the
            # first one to a client that offers both kinds, and Envoy refuses a client
            # with ML-DSA only when the classical one is first (tested).
            swap=$PQTK_CERT PQTK_CERT=$PQTK_SECOND_CERT PQTK_SECOND_CERT=$swap
            swap=$PQTK_KEY PQTK_KEY=$PQTK_SECOND_KEY PQTK_SECOND_KEY=$swap
            pq_file=$PQTK_CERT classical_file=$PQTK_SECOND_CERT
            PQTK_PQ_KEY=$PQTK_KEY PQTK_CLASSICAL_KEY=$PQTK_SECOND_KEY
            PQTK_CERT_SIG_PQ=$second_sig PQTK_CERT_SIG_CLASSICAL=$PQTK_CERT_SIG
            ;;
        *)
            fail "PQTK_CERT has a $first_class key and PQTK_SECOND_CERT has a $second_class key. With two certificates, one key must be PQ (ML-DSA) and the other classical."
            ;;
    esac
    # For a template that needs a fixed order (Envoy: the PQ certificate first).
    PQTK_PQ_CERT=$pq_file PQTK_CLASSICAL_CERT=$classical_file
    if [ "${DUAL_SERIALS:-no}" = yes ]; then
        PQTK_CERT_SERIAL_PQ=$(openssl x509 -in "$pq_file" -noout -serial | sed 's/^serial=//')
        PQTK_CERT_SERIAL_CLASSICAL=$(openssl x509 -in "$classical_file" -noout -serial | sed 's/^serial=//')
        case $PQTK_CERT_SERIAL_PQ$PQTK_CERT_SERIAL_CLASSICAL in
            '' | *[!0-9A-F]*) fail "cannot read the serial numbers of the two certificate files" ;;
        esac
        [ "$PQTK_CERT_SERIAL_PQ" != "$PQTK_CERT_SERIAL_CLASSICAL" ] ||
            fail "the two certificates have the same serial number. $SERVER cannot tell them apart in its log."
    fi
    # Empty: the template has no `tls_cert_sig` field then.
    PQTK_CERT_SIG=${DUAL_LOG_VALUE:-}
}

stop_proxy() {
    kill -"$STOP_SIGNAL" "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

# -- 4. Self-test. Sets `group` and `cipher`. Returns non-zero on a failure.
run_selftest() {
    # Exit code 2 means "no handshake". Retry while the proxy opens the port; stop after 20 s.
    # With ACME the proxy has no certificate at first: use the domain as the
    # server name, and wait PQTK_ACME_WAIT seconds for the first certificate.
    wait_seconds=20
    sni=
    if [ "$PQTK_ACME" = on ] && [ -z "$PQTK_CONFIG" ]; then
        wait_seconds=$PQTK_ACME_WAIT
        sni="--sni $PQTK_DOMAIN"
    fi
    deadline=$(($(date +%s) + wait_seconds))
    while :; do
        rc=0
        # shellcheck disable=SC2086  # CHECK_FLAGS and sni hold zero or more arguments
        out=$("$PROBE" check "127.0.0.1:$PQTK_LISTEN" --profile "$PQTK_PROFILE" --timeout 5 $sni $CHECK_FLAGS 2>&1) || rc=$?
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
        log "self-test FAILED: $SERVER served no certificate for $PQTK_DOMAIN in $wait_seconds seconds. Read the ACME messages above. This container stops now."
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
    [ -z "$PQTK_SECOND_CERT" ] || [ -n "$PQTK_CONFIG" ] || selftest_two_certificates
}

# Two more handshakes: a client with ML-DSA algorithms only must get the PQ
# certificate, and a client with classical algorithms only the classical one.
selftest_two_certificates() {
    for class in pq classical; do
        rc=0
        two=$("$PROBE" tls "127.0.0.1:$PQTK_LISTEN" --timeout 5 --signature-class "$class" 2>&1) || rc=$?
        got=$(printf '%s\n' "$two" | sed -n 's/^cert_key_algorithm: .* (\(.*\))$/\1/p' | head -n 1)
        if [ "$rc" -ne 0 ] || [ "$got" != "$class" ]; then
            log "self-test FAILED: a client with $class signature algorithms only did not get the $class certificate (probe exit code $rc, certificate key class '${got:-none}'). It stops now."
            printf '%s\n' "$two" | while IFS= read -r line; do log "  $line"; done
            return 1
        fi
    done
    return 0
}

# -- 6. One line per active limit.
print_limits() {
    if [ "$PROFILE_IS_DEFAULT" = yes ]; then
        log "note: PQTK_PROFILE is not set. The default is pq-required: this proxy refuses every classical handshake. For old clients, set PQTK_PROFILE=compat; those connections then have no protection against an attack on classical key exchange."
    fi
    if [ -n "$FIPS_TEXT" ]; then
        log "limit: this image is not FIPS 140-3 validated. It holds the OpenSSL FIPS Provider $fips_version, built from the source of CMVP certificate $FIPS_CERT, and the provider runs in FIPS mode. The certificate does not list this environment (Debian 13, a container)."
        case $PQTK_CIPHERSUITES in
            *CHACHA20*)
                log "limit: the FIPS module has no ChaCha20-Poly1305. A client that offers ChaCha20 cipher suites only cannot connect."
                ;;
        esac
    fi
    if [ -z "$PQTK_CONFIG" ] && [ -n "$PQTK_CLASSICAL" ]; then
        tls12=
        [ "$PQTK_MIN_TLS" = 1.2 ] && tls12=" This covers every TLS 1.2 connection."
        log "limit: classical fallback is ON ($PQTK_CLASSICAL): these connections have no protection against an attack on classical key exchange.$tls12"
    fi
    if [ -z "$PQTK_CONFIG" ] && [ "$PQTK_BACKEND_TLS" = local ]; then
        log "limit: the backend hop is classical TLS with no certificate check (PQTK_BACKEND_TLS=local). It is permitted only because the backend is on the loopback address ($PQTK_BACKEND_HOST): that traffic does not leave this host or pod."
    fi
    if [ -z "$PQTK_CONFIG" ] && [ -n "$PQTK_SECOND_CERT" ]; then
        log "limit: this listener has two certificates. A client that offers no ML-DSA signature algorithm gets the classical one ($PQTK_CERT_SIG_CLASSICAL). Those connections have no protection against a forged classical certificate."
        if [ "${DUAL_PREFERS:-pq}" = classical ]; then
            log "limit: $SERVER gives the classical certificate also to a client that offers both kinds of signature algorithm, and no setting changes that."
        fi
        if [ -z "${DUAL_LOG_VALUE:-}" ]; then
            log "limit: the access log has no tls_cert_sig field. $SERVER cannot log which certificate a connection got."
        fi
    fi
    case $CHECK_FLAGS in
        *--allow-aes128-tls13*)
            log "limit: $NAME accepts TLS_AES_128_GCM_SHA256 in TLS 1.3, and no setting changes that. For the full cipher policy, use $PREFIX-nginx or $PREFIX-haproxy."
            ;;
    esac
    if [ "$PQTK_SELFTEST" = on ] && printf '%s\n' "$out" | grep -q '^cert_strength: weak$'; then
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
    if [ -z "$PQTK_CONFIG" ]; then
        # Render again: the log field `tls_cert_sig` follows the certificate file.
        # A subshell: a failure in it must not stop the container.
        if ! (read_cert_sig && pqtk_render "$TEMPLATE_DIR/$CONF_NAME.template" "$CONF.new" && proxy_check "$CONF.new"); then
            rm -f "$CONF.new"
            log "reload REFUSED: the proxy does not accept the config or the certificate. The old state stays."
            return 0
        fi
        mv -f "$CONF.new" "$CONF"
    elif ! proxy_check "$CONF"; then
        log "reload REFUSED: the proxy does not accept the config or the certificate. The old state stays."
        return 0
    fi
    log "reload: SIGHUP received"
    kill -"$RELOAD_SIGNAL" "$pid" 2>/dev/null || true
    [ "$PQTK_SELFTEST" = on ] || return 0
    sleep 1
    if run_selftest; then
        log "self-test PASS after the reload: profile $PQTK_PROFILE, group $group, cipher $cipher"
    else
        stop_proxy
        exit 1
    fi
}

pqtk_main() {
    CHECK_FLAGS=${CHECK_FLAGS:-}
    RELOAD_SIGNAL=${RELOAD_SIGNAL:-}
    pqtk_settings
    pqtk_lists
    mkdir -p "$RUN_DIR"
    pqtk_fips

    if [ -n "$PQTK_CONFIG" ]; then
        CONF=$PQTK_CONFIG
        log "PQTK_CONFIG is set: $NAME uses your config file $CONF. It ignores PQTK_BACKEND, PQTK_BACKEND_TLS, PQTK_MODE, PQTK_ALPN, PQTK_METRICS, and PQTK_FALLBACK_GROUPS."
    else
        CONF=$RUN_DIR/$CONF_NAME
        read_cert_sig
        pqtk_render "$TEMPLATE_DIR/$CONF_NAME.template" "$CONF"
    fi

    # -- 2. Check.
    proxy_check "$CONF" || fail "$SERVER refused the config $CONF"

    # -- 3. Start.
    proxy_start "$CONF"
    if [ "$PQTK_ACME" = on ] && [ -z "$PQTK_CONFIG" ]; then
        log "ACME is ON: $SERVER obtains the certificate for $PQTK_DOMAIN from $PQTK_ACME_SERVER. The image waits up to $PQTK_ACME_WAIT seconds for it."
        if ! grep -q " $PQTK_ACME_DIR " /proc/mounts 2>/dev/null; then
            log "limit: the ACME directory $PQTK_ACME_DIR is not a volume. Each new container asks the CA for a new certificate, and a public CA limits that. Mount a volume at $PQTK_ACME_DIR."
        fi
    fi
    reload=0
    trap 'kill -"$STOP_SIGNAL" "$pid" 2>/dev/null || true' TERM QUIT INT
    trap 'reload=1' HUP

    # -- 4 and 5. Self-test; fail closed.
    out=
    if [ "$PQTK_SELFTEST" = on ]; then
        if ! run_selftest; then
            stop_proxy
            exit 1
        fi
        log "self-test PASS: $(proxy_version), $(tls_lib_version)$FIPS_TEXT, profile $PQTK_PROFILE, group $group, cipher $cipher"
    else
        log "self-test is OFF (PQTK_SELFTEST=off). This container has no proof of PQ key exchange."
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
