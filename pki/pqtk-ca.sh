#!/bin/sh
# pqtk-ca.sh: a reference private CA with ML-DSA, from OpenSSL 3.5 commands only.
# Spec: specs/08-private-pki-mldsa.md, Part 2. Docs: docs/private-pki.md.
#
# This script is a reference. It writes no cryptography: each key, request,
# certificate, and CRL comes from an `openssl` command. Production use needs key
# protection that fits your organization.
# -f: no file name expansion. A DNS name can start with `*.`.
set -euf
umask 077

PROGRAM=pqtk-ca
OPENSSL=${PQTK_OPENSSL:-openssl}

LEAF_ALGORITHMS="ML-DSA-44 ML-DSA-65 ML-DSA-87"
ROOT_ALGORITHMS="$LEAF_ALGORITHMS SLH-DSA-SHA2-128s SLH-DSA-SHA2-192s SLH-DSA-SHA2-256s"
CNSA_ALGORITHM=ML-DSA-87
LEAF_DAYS_LIMIT=7

die() {
    echo "$PROGRAM: error: $*" >&2
    exit 1
}

note() {
    echo "$PROGRAM: $*" >&2
}

usage() {
    cat >&2 <<'EOF'
Usage:
  pqtk-ca.sh init-root       --dir DIR [--algorithm ML-DSA-87] [--days 3650] [--name TEXT]
                             (--passfile FILE | --no-passphrase) [--profile cnsa]
  pqtk-ca.sh init-issuing    --dir DIR [--algorithm ML-DSA-65] [--name TEXT] [--profile cnsa]
  pqtk-ca.sh sign-issuing    --dir ROOT_DIR --csr FILE --out FILE [--days 365] [--passfile FILE]
  pqtk-ca.sh install-issuing --dir DIR --cert FILE --root FILE [--cert FILE --root FILE]
  pqtk-ca.sh issue           --dir DIR --dns NAME [--dns NAME]... --out DIR [--days 7]
                             [--algorithm ML-DSA-65] [--key-form seed-only|openssl] [--profile cnsa]
  pqtk-ca.sh revoke          --dir DIR --cert FILE [--passfile FILE]
  pqtk-ca.sh crl             --dir DIR --out FILE [--days 7] [--passfile FILE]
EOF
    exit 2
}

# Run one openssl command. Show its messages only when it fails.
run() {
    if ! "$OPENSSL" "$@" >"$LOG" 2>&1; then
        cat "$LOG" >&2
        die "the command \`openssl $1\` failed"
    fi
}

check_openssl() {
    version=$("$OPENSSL" version 2>/dev/null) || die "no \`$OPENSSL\` command. OpenSSL 3.5 or later is necessary."
    case $version in
    "OpenSSL "*) ;;
    *) die "\`$OPENSSL\` is not OpenSSL ($version). OpenSSL 3.5 or later is necessary." ;;
    esac
    number=${version#OpenSSL }
    number=${number%% *}
    major=${number%%.*}
    rest=${number#*.}
    minor=${rest%%.*}
    case $major$minor in
    *[!0-9]*) die "the OpenSSL version is not readable ($version)." ;;
    esac
    if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then
        die "OpenSSL $number has no ML-DSA. OpenSSL 3.5 or later is necessary."
    fi
}

# Each named value must be set.
need() {
    for value in "$@"; do
        [ -n "$value" ] || usage
    done
}

in_list() {
    for item in $2; do
        [ "$item" = "$1" ] && return 0
    done
    return 1
}

check_days() {
    case $1 in
    '' | *[!0-9]* | 0*) die "--days must be a whole number above zero (got '$1')." ;;
    esac
}

check_new() {
    [ ! -e "$1" ] || die "$1 exists already. This script replaces no file."
}

check_file() {
    [ -f "$1" ] || die "no file $1."
}

# The key of a CA directory, with the passphrase option when one is given.
pass_args() {
    if [ -n "$PASSFILE" ]; then
        check_file "$PASSFILE"
        printf '%s\n%s\n' -passin "file:$PASSFILE"
    fi
}

write_ca_config() {
    dir=$1
    mkdir -p "$dir/db/newcerts"
    : >"$dir/db/index.txt"
    "$OPENSSL" rand -hex 16 >"$dir/db/serial"
    echo 01 >"$dir/db/crlnumber"
    cat >"$dir/ca.cnf" <<'EOF'
# Written by pqtk-ca.sh. The directory comes from the environment variable PQTK_CA_DIR.
[ca]
default_ca = pqtk
[pqtk]
dir = $ENV::PQTK_CA_DIR
database = $dir/db/index.txt
new_certs_dir = $dir/db/newcerts
serial = $dir/db/serial
crlnumber = $dir/db/crlnumber
default_md = default
policy = pqtk_policy
unique_subject = no
copy_extensions = none
crl_extensions = crl_ext
[pqtk_policy]
commonName = supplied
[crl_ext]
authorityKeyIdentifier = keyid
[issuing_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
}

absolute() {
    (cd "$1" && pwd)
}

signature_algorithm() {
    "$OPENSSL" x509 -in "$1" -noout -text | sed -n 's/^ *Signature Algorithm: //p' | head -n 1
}

public_key_of_cert() {
    "$OPENSSL" x509 -in "$1" -noout -pubkey
}

cmd_init_root() {
    need "$DIR"
    [ -z "$PROFILE" ] || ALGORITHM=${ALGORITHM:-$CNSA_ALGORITHM}
    ALGORITHM=${ALGORITHM:-ML-DSA-87}
    in_list "$ALGORITHM" "$ROOT_ALGORITHMS" || die "the root algorithm '$ALGORITHM' is not in the list: $ROOT_ALGORITHMS."
    [ -z "$PROFILE" ] || [ "$ALGORITHM" = "$CNSA_ALGORITHM" ] || die "the profile cnsa permits $CNSA_ALGORITHM only."
    DAYS=${DAYS:-3650}
    check_days "$DAYS"
    if [ -z "$PASSFILE" ] && [ "$NO_PASSPHRASE" != yes ]; then
        die "give --passfile FILE for the root key, or --no-passphrase as an explicit choice."
    fi
    [ -z "$PASSFILE" ] || [ "$NO_PASSPHRASE" != yes ] || die "give --passfile or --no-passphrase, not both."
    check_new "$DIR"
    mkdir -p "$DIR"
    NEW_DIR=$DIR
    write_ca_config "$DIR"
    if [ -n "$PASSFILE" ]; then
        check_file "$PASSFILE"
        [ -s "$PASSFILE" ] || die "the passphrase file $PASSFILE is empty."
        run genpkey -algorithm "$ALGORITHM" -aes-256-cbc -pass "file:$PASSFILE" -out "$DIR/ca.key"
        run req -x509 -new -key "$DIR/ca.key" -passin "file:$PASSFILE" -out "$DIR/ca.crt" \
            -days "$DAYS" -subj "/CN=${NAME:-PQTK reference root $ALGORITHM}" \
            -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
    else
        note "limit: the root key file has no passphrase. Every reader of the file can sign as the root."
        run genpkey -algorithm "$ALGORITHM" -out "$DIR/ca.key"
        run req -x509 -new -key "$DIR/ca.key" -out "$DIR/ca.crt" \
            -days "$DAYS" -subj "/CN=${NAME:-PQTK reference root $ALGORITHM}" \
            -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
    fi
    chmod 0400 "$DIR/ca.key"
    chmod 0444 "$DIR/ca.crt"
    NEW_DIR=""
    note "root made: $DIR/ca.crt ($ALGORITHM, $DAYS days). Keep $DIR on a machine with no network."
}

cmd_init_issuing() {
    need "$DIR"
    [ -z "$PROFILE" ] || ALGORITHM=${ALGORITHM:-$CNSA_ALGORITHM}
    ALGORITHM=${ALGORITHM:-ML-DSA-65}
    in_list "$ALGORITHM" "$LEAF_ALGORITHMS" || die "the issuing CA algorithm '$ALGORITHM' is not in the list: $LEAF_ALGORITHMS."
    [ -z "$PROFILE" ] || [ "$ALGORITHM" = "$CNSA_ALGORITHM" ] || die "the profile cnsa permits $CNSA_ALGORITHM only."
    check_new "$DIR"
    mkdir -p "$DIR"
    NEW_DIR=$DIR
    write_ca_config "$DIR"
    run genpkey -algorithm "$ALGORITHM" -out "$DIR/ca.key"
    run req -new -key "$DIR/ca.key" -out "$DIR/ca.csr" -subj "/CN=${NAME:-PQTK reference issuing CA}"
    chmod 0400 "$DIR/ca.key"
    NEW_DIR=""
    note "request made: $DIR/ca.csr ($ALGORITHM). Take this one file to the root machine."
    note "limit: the issuing CA key file has no passphrase. Protect $DIR/ca.key."
}

cmd_sign_issuing() {
    need "$DIR" "$CSR" "$OUT"
    check_file "$DIR/ca.key"
    check_file "$CSR"
    check_new "$OUT"
    DAYS=${DAYS:-365}
    check_days "$DAYS"
    run req -in "$CSR" -noout -verify
    PQTK_CA_DIR=$(absolute "$DIR")
    export PQTK_CA_DIR
    # shellcheck disable=SC2046  # two words, or none
    run ca -batch -notext -config "$DIR/ca.cnf" -cert "$DIR/ca.crt" -keyfile "$DIR/ca.key" \
        $(pass_args) -in "$CSR" -out "$OUT" -days "$DAYS" -extensions issuing_ca
    chmod 0444 "$OUT"
    note "issuing CA certificate made: $OUT ($DAYS days). Take it and $DIR/ca.crt to the issuing machine."
}

cmd_install_issuing() {
    need "$DIR" "$CERTS" "$ROOTS"
    check_file "$DIR/ca.key"
    check_new "$DIR/ca.crt"
    key_public=$("$OPENSSL" pkey -in "$DIR/ca.key" -pubout)
    first=""
    last=""
    count=0
    roots_count=0
    for root in $ROOTS; do
        roots_count=$((roots_count + 1))
    done
    for cert in $CERTS; do
        count=$((count + 1))
        position=0
        root=""
        for candidate in $ROOTS; do
            position=$((position + 1))
            [ "$position" -eq "$count" ] && root=$candidate
        done
        [ -n "$root" ] || die "each --cert needs one --root, in the same order."
        check_file "$cert"
        check_file "$root"
        "$OPENSSL" verify -x509_strict -CAfile "$root" "$cert" >"$LOG" 2>&1 ||
            die "$cert does not verify against $root. Nothing is installed."
        [ "$(public_key_of_cert "$cert")" = "$key_public" ] ||
            die "$cert is not a certificate of the key in $DIR. Nothing is installed."
        # A server sends the certificate with the SLH-DSA signature first (PKI-R13).
        case $(signature_algorithm "$cert") in
        SLH-DSA*) first="$first $cert" ;;
        *) last="$last $cert" ;;
        esac
    done
    [ "$count" -eq "$roots_count" ] || die "each --cert needs one --root, in the same order."
    [ "$count" -le 2 ] || die "at most two certificates: one for each root."
    # shellcheck disable=SC2086  # a list of file names with no space
    cat $first $last >"$DIR/chain.crt"
    # shellcheck disable=SC2086
    set -- $first $last
    cp "$1" "$DIR/ca.crt"
    # shellcheck disable=SC2086
    cat $ROOTS >"$DIR/roots.crt"
    chmod 0444 "$DIR/ca.crt" "$DIR/chain.crt" "$DIR/roots.crt"
    note "issuing CA ready: $DIR ($count certificate(s))."
}

check_dns_name() {
    bare=${1#\*.}
    case $bare in
    '' | *[!A-Za-z0-9.-]* | .* | *. | -* | *..*) die "the DNS name '$1' is not permitted. Use letters, digits, '.', '-', and a leading '*.' only." ;;
    esac
}

cmd_issue() {
    need "$DIR" "$DNS" "$OUT"
    check_file "$DIR/ca.key"
    [ -f "$DIR/chain.crt" ] || die "the issuing CA in $DIR has no certificate. Run install-issuing first."
    [ -z "$PROFILE" ] || ALGORITHM=${ALGORITHM:-$CNSA_ALGORITHM}
    ALGORITHM=${ALGORITHM:-ML-DSA-65}
    in_list "$ALGORITHM" "$LEAF_ALGORITHMS" || die "the leaf algorithm '$ALGORITHM' is not in the list: $LEAF_ALGORITHMS."
    [ -z "$PROFILE" ] || [ "$ALGORITHM" = "$CNSA_ALGORITHM" ] || die "the profile cnsa permits $CNSA_ALGORITHM only."
    KEY_FORM=${KEY_FORM:-seed-only}
    case $KEY_FORM in
    seed-only | openssl) ;;
    *) die "the key form '$KEY_FORM' is not known. Use seed-only or openssl." ;;
    esac
    DAYS=${DAYS:-$LEAF_DAYS_LIMIT}
    check_days "$DAYS"
    san=""
    first_name=""
    for name in $DNS; do
        check_dns_name "$name"
        [ -n "$first_name" ] || first_name=$name
        san="${san:+$san,}DNS:$name"
    done
    check_new "$OUT"
    [ "$DAYS" -le "$LEAF_DAYS_LIMIT" ] ||
        note "limit: a leaf lifetime of $DAYS days is above $LEAF_DAYS_LIMIT days. A short lifetime is the first answer to a stolen key."
    mkdir -p "$OUT"
    NEW_DIR=$OUT
    run genpkey -algorithm "$ALGORITHM" -out "$OUT/tls.key.tmp"
    if [ "$KEY_FORM" = seed-only ]; then
        # The one form that nginx, HAProxy, Caddy, and Envoy all read (tested).
        run pkey -in "$OUT/tls.key.tmp" -provparam ml-dsa.output_formats=seed-only -out "$OUT/tls.key"
        rm -f "$OUT/tls.key.tmp"
    else
        mv "$OUT/tls.key.tmp" "$OUT/tls.key"
    fi
    run req -new -key "$OUT/tls.key" -out "$OUT/tls.csr" -subj "/CN=$first_name"
    cat >"$OUT/tls.ext" <<EOF
subjectAltName = $san
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
    PQTK_CA_DIR=$(absolute "$DIR")
    export PQTK_CA_DIR
    run ca -batch -notext -config "$DIR/ca.cnf" -cert "$DIR/ca.crt" -keyfile "$DIR/ca.key" \
        -in "$OUT/tls.csr" -out "$OUT/leaf.crt" -days "$DAYS" -extfile "$OUT/tls.ext"
    cat "$OUT/leaf.crt" "$DIR/chain.crt" >"$OUT/tls.crt"
    cp "$DIR/roots.crt" "$OUT/roots.crt"
    rm -f "$OUT/tls.csr" "$OUT/tls.ext"
    chmod 0400 "$OUT/tls.key"
    chmod 0444 "$OUT/tls.crt" "$OUT/leaf.crt" "$OUT/roots.crt"
    NEW_DIR=""
    note "certificate made: $OUT/tls.crt and $OUT/tls.key ($ALGORITHM, $DAYS days, $san)."
}

cmd_revoke() {
    need "$DIR" "$CERTS"
    check_file "$DIR/ca.key"
    PQTK_CA_DIR=$(absolute "$DIR")
    export PQTK_CA_DIR
    for cert in $CERTS; do
        check_file "$cert"
        # shellcheck disable=SC2046
        run ca -config "$DIR/ca.cnf" -cert "$DIR/ca.crt" -keyfile "$DIR/ca.key" $(pass_args) -revoke "$cert"
        note "revoked: $cert. Make a new CRL with the command crl."
    done
}

cmd_crl() {
    need "$DIR" "$OUT"
    check_file "$DIR/ca.key"
    DAYS=${DAYS:-7}
    check_days "$DAYS"
    PQTK_CA_DIR=$(absolute "$DIR")
    export PQTK_CA_DIR
    # shellcheck disable=SC2046
    run ca -config "$DIR/ca.cnf" -cert "$DIR/ca.crt" -keyfile "$DIR/ca.key" $(pass_args) \
        -gencrl -crldays "$DAYS" -out "$OUT.tmp"
    mv "$OUT.tmp" "$OUT"
    chmod 0444 "$OUT"
    note "CRL made: $OUT ($DAYS days)."
}

[ $# -ge 1 ] || usage
COMMAND=$1
shift

DIR="" ALGORITHM="" DAYS="" NAME="" PASSFILE="" NO_PASSPHRASE="" PROFILE=""
CSR="" OUT="" CERTS="" ROOTS="" DNS="" KEY_FORM=""

no_space() {
    case $2 in
    *[[:space:]]*) die "the value of $1 must have no space." ;;
    esac
}

while [ $# -gt 0 ]; do
    option=$1
    case $option in
    --no-passphrase)
        NO_PASSPHRASE=yes
        shift
        continue
        ;;
    --dir | --algorithm | --days | --name | --passfile | --profile | --csr | --out | --cert | --root | --dns | --key-form)
        [ $# -ge 2 ] || die "the option $option needs a value."
        value=$2
        shift 2
        ;;
    *) die "the option '$option' is not known." ;;
    esac
    case $option in
    --dir) DIR=$value ;;
    --algorithm) ALGORITHM=$value ;;
    --days) DAYS=$value ;;
    --name)
        case $value in
        '' | */* | *[!A-Za-z0-9\ ._-]*) die "the name can have letters, digits, spaces, '.', '_', and '-' only." ;;
        esac
        NAME=$value
        ;;
    --passfile)
        no_space --passfile "$value"
        PASSFILE=$value
        ;;
    --profile)
        [ "$value" = cnsa ] || die "the profile '$value' is not known. The one profile is cnsa."
        PROFILE=$value
        ;;
    --csr) CSR=$value ;;
    --out) OUT=$value ;;
    --cert)
        no_space --cert "$value"
        CERTS="${CERTS:+$CERTS }$value"
        ;;
    --root)
        no_space --root "$value"
        ROOTS="${ROOTS:+$ROOTS }$value"
        ;;
    --dns)
        no_space --dns "$value"
        DNS="${DNS:+$DNS }$value"
        ;;
    --key-form) KEY_FORM=$value ;;
    esac
done

check_openssl
LOG=$(mktemp)
# NEW_DIR is a directory that this run made. A run that fails leaves no part of it.
NEW_DIR=""
cleanup() {
    rm -f "$LOG"
    if [ -n "$NEW_DIR" ]; then
        rm -rf "$NEW_DIR"
    fi
}
trap cleanup EXIT

case $COMMAND in
init-root) cmd_init_root ;;
init-issuing) cmd_init_issuing ;;
sign-issuing) cmd_sign_issuing ;;
install-issuing) cmd_install_issuing ;;
issue) cmd_issue ;;
revoke) cmd_revoke ;;
crl) cmd_crl ;;
*) usage ;;
esac
