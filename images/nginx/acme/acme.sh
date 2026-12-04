#!/bin/sh
# The ACME sidecar of the dk-nginx example (compose.acme.yaml). It runs in the
# official lego image.
#   acme.sh init     Get the first certificate, then exit.
#   acme.sh renew    Check for a renewal at each interval. After a new
#                    certificate: copy it, then send SIGHUP to dk-nginx.
#   acme.sh deploy   The lego deploy hook. Do not call it by hand.
# The `renew` container shares the PID namespace of dk-nginx, where the
# entrypoint of dk-nginx is process 1.
set -eu

ACME_DIR=/acme
CERT_DIR=/certs
# The uid of every proxy image.
PROXY_UID=101

: "${DK_DOMAIN:?Set DK_DOMAIN to the DNS name of the certificate.}"
: "${DK_ACME_EMAIL:?Set DK_ACME_EMAIL to the contact address for the CA.}"
DK_ACME_SERVER=${DK_ACME_SERVER:-letsencrypt}
DK_ACME_INTERVAL=${DK_ACME_INTERVAL:-43200}

log() { printf 'acme: %s\n' "$*" >&2; }

# `lego run` gets the certificate, or renews it when it is due. It calls the
# deploy hook only after a new certificate. More settings come from the
# LEGO_* variables of the container.
lego_run() {
    /lego --log.format text run --accept-tos --path "$ACME_DIR" \
        --domains "$DK_DOMAIN" --email "$DK_ACME_EMAIL" --server "$DK_ACME_SERVER" \
        --key-type EC384 --http --deploy-hook "/bin/sh /acme.sh deploy"
}

# Copy the certificate chain and the key for the proxy. Write each file under
# a new name and rename it, so the proxy never reads a part of a file.
deploy() {
    : "${LEGO_HOOK_CERT_PATH:?the hook has no certificate path}"
    : "${LEGO_HOOK_CERT_KEY_PATH:?the hook has no key path}"
    umask 077
    cp "$LEGO_HOOK_CERT_PATH" "$CERT_DIR/tls.crt.new"
    cp "$LEGO_HOOK_CERT_KEY_PATH" "$CERT_DIR/tls.key.new"
    chown "$PROXY_UID:$PROXY_UID" "$CERT_DIR/tls.crt.new" "$CERT_DIR/tls.key.new"
    chmod 0444 "$CERT_DIR/tls.crt.new"
    chmod 0400 "$CERT_DIR/tls.key.new"
    mv -f "$CERT_DIR/tls.crt.new" "$CERT_DIR/tls.crt"
    mv -f "$CERT_DIR/tls.key.new" "$CERT_DIR/tls.key"
    log "installed a new certificate for $DK_DOMAIN"
    if [ "${DK_ACME_RELOAD:-off}" = on ]; then
        kill -HUP 1
        log "sent SIGHUP to the proxy"
    fi
}

case ${1:-} in
    init)
        lego_run
        [ -s "$CERT_DIR/tls.crt" ] && [ -s "$CERT_DIR/tls.key" ] ||
            {
                log "ERROR: no certificate in $CERT_DIR after the first run"
                exit 1
            }
        ;;
    renew)
        while :; do
            sleep "$DK_ACME_INTERVAL"
            lego_run || log "ERROR: the renewal check failed. The old certificate stays. Next try in $DK_ACME_INTERVAL s."
        done
        ;;
    deploy)
        deploy
        ;;
    *)
        log "usage: acme.sh init|renew"
        exit 64
        ;;
esac
