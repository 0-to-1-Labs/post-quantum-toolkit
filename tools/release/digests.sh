#!/bin/sh
# The second channel for the digests of a release (specs/01-pq-proxy-images.md,
# "The second channel for the digest"; IMG-R37).
# A maintainer runs this on their own machine, not in GitHub. The key is an
# SLH-DSA key that never enters GitHub. SLH-DSA needs hash functions only.
# This script writes no cryptography: OpenSSL 3.5 or later does each step.
#
#   digests.sh keygen KEY PUB        make the key pair (once; keep KEY offline)
#   digests.sh check DIGESTS         compare each line with the registries and the files
#   digests.sh sign DIGESTS KEY      write DIGESTS.sig
#   digests.sh verify DIGESTS PUB    check DIGESTS.sig; a user runs this
#
# A line of DIGESTS is one of:
#   image <ghcr repository> <docker hub repository> <tag> sha256:<digest>
#   file <name> sha256:<digest>
# `check` needs crane for an image line, and the file in this directory for a file line.
set -eu

ALGORITHM=SLH-DSA-SHA2-256s
OPENSSL=${OPENSSL:-openssl}
CRANE=${CRANE:-crane}

fail() {
    echo "digests.sh: $*" >&2
    exit 1
}

need_openssl() {
    "$OPENSSL" list -signature-algorithms 2>/dev/null | grep -q "$ALGORITHM" ||
        fail "$OPENSSL has no $ALGORITHM. Use OpenSSL 3.5 or later (set OPENSSL=<path>)."
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

check() {
    lines=0
    while read -r kind a b c d; do
        case $kind in
            '' | '#'*) continue ;;
            image)
                [ -n "$d" ] || fail "bad image line: $kind $a $b $c"
                for repo in "$a" "$b"; do
                    found=$("$CRANE" digest "$repo:$c") || fail "cannot read the digest of $repo:$c"
                    [ "$found" = "$d" ] || fail "$repo:$c has the digest $found; DIGESTS says $d"
                done
                ;;
            file)
                if [ -z "$b" ] || [ -n "$c" ]; then
                    fail "bad file line: $kind $a $b $c"
                fi
                [ -f "$a" ] || fail "the file $a is not in this directory"
                found="sha256:$(sha256_of "$a")"
                [ "$found" = "$b" ] || fail "$a has the digest $found; DIGESTS says $b"
                ;;
            *) fail "unknown line kind: $kind" ;;
        esac
        lines=$((lines + 1))
    done <"$1"
    [ "$lines" -gt 0 ] || fail "$1 has no line"
    echo "digests.sh: $lines lines of $1 equal the registries and the files"
}

[ $# -ge 2 ] || fail "usage: digests.sh keygen KEY PUB | check DIGESTS | sign DIGESTS KEY | verify DIGESTS PUB"
command=$1
shift
case $command in
    keygen)
        [ $# -eq 2 ] || fail "usage: digests.sh keygen KEY PUB"
        need_openssl
        [ ! -e "$1" ] || fail "$1 exists. This script does not replace a key."
        (umask 077 && "$OPENSSL" genpkey -algorithm "$ALGORITHM" -out "$1")
        "$OPENSSL" pkey -in "$1" -pubout -out "$2"
        echo "digests.sh: public key fingerprint (SHA-256 of the DER form):"
        "$OPENSSL" pkey -pubin -in "$2" -outform DER | "$OPENSSL" dgst -sha256 -r | cut -d ' ' -f 1
        ;;
    check)
        [ $# -eq 1 ] || fail "usage: digests.sh check DIGESTS"
        check "$1"
        ;;
    sign)
        [ $# -eq 2 ] || fail "usage: digests.sh sign DIGESTS KEY"
        need_openssl
        "$OPENSSL" pkeyutl -sign -in "$1" -inkey "$2" -out "$1.sig"
        echo "digests.sh: wrote $1.sig"
        ;;
    verify)
        [ $# -eq 2 ] || fail "usage: digests.sh verify DIGESTS PUB"
        need_openssl
        "$OPENSSL" pkeyutl -verify -in "$1" -pubin -inkey "$2" -sigfile "$1.sig" >/dev/null 2>&1 ||
            fail "the signature $1.sig does not fit $1 and the key $2. Do not use these digests."
        echo "digests.sh: the signature of $1 is good"
        ;;
    *) fail "unknown command: $command" ;;
esac
