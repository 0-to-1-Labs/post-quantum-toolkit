#!/bin/sh
# Collect the facts of one host for the distro remediation (specs/03; DST-R8, DST-R14).
# This script reads only. It reads no private key: it prints the path of a key, never
# its content. It needs a POSIX shell only, so it runs on a host with no Ansible:
#
#   sudo sh pqtk-frontend-facts.sh --text
#
# With no option it prints one fact per line, fields divided by a tab, for the playbook.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
tab=$(printf '\t')
mode=${1:-lines}

line() {
    kind=$1
    shift
    out=$kind
    for field in "$@"; do
        out="$out$tab$field"
    done
    printf '%s\n' "$out"
}

collect() {
    # shellcheck disable=SC1091
    ( . /etc/os-release 2>/dev/null; line os "${ID:-unknown}" "${VERSION_ID:-unknown}" "${PRETTY_NAME:-unknown}" )
    line openssl "$(openssl version 2>/dev/null | cut -d' ' -f2)"
    line arch "$(uname -m)"
    [ -d /run/systemd/system ] && line systemd yes

    # The servers, from the package manager.
    for package in nginx haproxy apache2; do
        version=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null) || continue
        [ -n "$version" ] && line server "$package" "$version"
    done

    # Each TCP port with a listener, and the name of its program.
    ss -ltnpH 2>/dev/null | awk -v OFS="$tab" '{
        n = split($4, a, ":"); port = a[n]
        program = "-"; if (match($0, /users:\(\("[^"]+"/)) program = substr($0, RSTART + 9, RLENGTH - 10)
        key = port " " program; if (!(key in seen)) { seen[key] = 1; print "listen", port, program } }'

    # The certificate and key files that each server config names. Paths only.
    if command -v nginx >/dev/null 2>&1; then
        nginx -T 2>/dev/null | awk -v OFS="$tab" '
            $1 == "ssl_certificate" { sub(/;$/, "", $2); print "cert", "nginx", $2 }
            $1 == "ssl_certificate_key" { sub(/;$/, "", $2); print "key", "nginx", $2 }' | sort -u
    fi
    if [ -d /etc/apache2 ]; then
        grep -rhE '^[[:space:]]*SSLCertificate(Key)?File[[:space:]]' /etc/apache2/sites-enabled \
            /etc/apache2/mods-enabled 2>/dev/null | awk -v OFS="$tab" '
            $1 == "SSLCertificateFile" { print "cert", "apache2", $2 }
            $1 == "SSLCertificateKeyFile" { print "key", "apache2", $2 }' | sort -u
    fi
    if [ -f /etc/haproxy/haproxy.cfg ]; then
        # HAProxy has the certificate and the key in one file.
        grep -oE '[[:space:]]crt[[:space:]]+[^[:space:]]+' /etc/haproxy/haproxy.cfg 2>/dev/null \
            | awk -v OFS="$tab" '{ print "cert", "haproxy", $2; print "key", "haproxy", $2 }' | sort -u
    fi

    # What the role can use on this host.
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        line runtime docker "$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
    fi
    if command -v podman >/dev/null 2>&1; then
        line runtime podman "$(podman --version 2>/dev/null | awk '{ print $3 }')"
    fi
    command -v nft >/dev/null 2>&1 && line nft "$(nft --version 2>/dev/null | awk '{ print $2 }')"

    # The front end of this project, when a run made one before.
    if [ -f /var/lib/pqtk-frontend/method ]; then
        active=no
        systemctl is-active --quiet pqtk-frontend 2>/dev/null && active=yes
        moved=no
        systemctl is-active --quiet pqtk-frontend-port 2>/dev/null && moved=yes
        line frontend "$(cat /var/lib/pqtk-frontend/method)" "$active" "$moved"
    fi
    line end ok
}

if [ "$mode" = --text ]; then
    collect | awk -F "$tab" '
        $1 == "os" { print "System:        " $4 }
        $1 == "openssl" { print "OpenSSL:       " $2; split($2, v, ".")
            if (v[1] < 3 || (v[1] == 3 && v[2] < 5)) old = 1 }
        $1 == "server" { print "Server:        " $2 " " $3 }
        $1 == "listen" { ports = ports " " $2 "(" $3 ")" }
        $1 == "cert" { print "Certificate:   " $3 " (" $2 ")" }
        $1 == "key" { print "Key file:      " $3 " (" $2 ")" }
        $1 == "runtime" { print "Runtime:       " $2 " " $3 }
        $1 == "frontend" { print "PQTK front end: method " $2 ", active " $3 ", public port moved " $4 }
        END { print "Listeners:    " ports
            if (old) print "Finding: this OpenSSL has no hybrid group. A server that uses it cannot give post-quantum key exchange."
            print "Check each TLS port from another host: pqtk-probe tls <this host>:<port>" }'
else
    collect
fi
