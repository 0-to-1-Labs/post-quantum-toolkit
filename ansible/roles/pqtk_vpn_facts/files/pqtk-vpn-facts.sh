#!/bin/sh
# Collect the VPN facts of one host (specs/12, Part 1; VPN-R1).
# This script reads only, and it prints no key. `wg show ... dump` holds each key of an
# interface: awk reads it here on the host and prints only whether a pre-shared key is set.
# Output: one fact per line, fields divided by a tab. The first field is the kind.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
tab=$(printf '\t')

if command -v wg >/dev/null 2>&1; then
    printf 'wireguard\t%s\n' "$(wg --version 2>/dev/null | cut -d' ' -f2)"
    for interface in $(wg show interfaces 2>/dev/null); do
        conf=no
        [ -f "/etc/wireguard/$interface.conf" ] && conf=yes
        # Line 1 of the dump: the interface (private key, public key, port, mark).
        # Each next line: a peer (public key, pre-shared key, endpoint, allowed IPs,
        # latest handshake, received, sent, keepalive).
        wg show "$interface" dump 2>/dev/null | awk -F "$tab" -v OFS="$tab" \
            -v interface="$interface" -v conf="$conf" '
            NR == 1 { own = $2; next }
            { print "wg-peer", interface, own, $1, ($2 == "(none)" ? "no" : "yes"), $3, $4, $5, conf }'
    done
fi

if command -v swanctl >/dev/null 2>&1; then
    printf 'strongswan\t%s\n' "$(swanctl --version 2>/dev/null | sed -n 's/.*swanctl \([0-9][0-9.]*\).*/\1/p' | head -n 1)"
    # A connection: "<name>: IKEv2, ..." and, when a PPK is set, "  ppk: <id>, [not ]required".
    swanctl --list-conns 2>/dev/null | awk -v OFS="$tab" '
        /^[^ ].*: IKEv/ { if (name != "") print "ike-conn", name, id, required, children
                          name = $1; sub(/:$/, "", name); id = "-"; required = "no"; children = "" }
        /^  ppk: / { id = $2; sub(/,$/, "", id); required = ($3 == "required") ? "yes" : "no" }
        # A child of the connection: "  <name>: TUNNEL, ..." or TRANSPORT, BEET, PASS, DROP.
        /^  [^ ]+: (TUNNEL|TRANSPORT|BEET)/ { child = $1; sub(/:$/, "", child)
                          children = (children == "") ? child : children "," child }
        END { if (name != "") print "ike-conn", name, id, required, children }'
    # An IKE SA, in the raw form: "list-sa event {<name> {uniqueid=1 ... ppk=yes ...".
    swanctl --list-sas --raw 2>/dev/null | awk -v OFS="$tab" '
        /^list-sa event/ {
            name = $3; sub(/^\{/, "", name)
            state = "-"; ppk = "no"; ke = "-"; encr = "-"
            for (i = 4; i <= NF; i++) {
                if ($i ~ /^state=/ && state == "-") { state = substr($i, 7) }
                if ($i == "ppk=yes") { ppk = "yes" }
                if ($i ~ /^dh-group=/ && ke == "-") { ke = substr($i, 10) }
                if ($i ~ /^encr-alg=/ && encr == "-") { encr = substr($i, 10) }
                if ($i ~ /^child-sas$/) { break }
            }
            print "ike-sa", name, state, ppk, ke, encr }'
fi
printf 'end\tok\n'
