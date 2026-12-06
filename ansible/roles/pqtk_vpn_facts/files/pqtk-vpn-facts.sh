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
        # What manages the interface: the conf file of wg-quick, or a .netdev file of
        # systemd-networkd with the name of the interface and the kind wireguard.
        manager=none
        conf=-
        if [ -f "/etc/wireguard/$interface.conf" ]; then
            manager=wg-quick
            conf=/etc/wireguard/$interface.conf
        else
            for netdev in /etc/systemd/network/*.netdev; do
                [ -f "$netdev" ] || continue
                if grep -Eq "^[[:space:]]*Name[[:space:]]*=[[:space:]]*${interface}[[:space:]]*\$" "$netdev" &&
                    grep -Eiq '^[[:space:]]*Kind[[:space:]]*=[[:space:]]*wireguard[[:space:]]*$' "$netdev"; then
                    manager=networkd
                    conf=$netdev
                    break
                fi
            done
        fi
        # Line 1 of the dump: the interface (private key, public key, port, mark).
        # Each next line: a peer (public key, pre-shared key, endpoint, allowed IPs,
        # latest handshake, received, sent, keepalive).
        wg show "$interface" dump 2>/dev/null | awk -F "$tab" -v OFS="$tab" \
            -v interface="$interface" -v manager="$manager" -v conf="$conf" '
            NR == 1 { own = $2; next }
            { print "wg-peer", interface, own, $1, ($2 == "(none)" ? "no" : "yes"), $3, $4, $5, manager, conf }'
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
    # A policy that holds or drops traffic while no tunnel is up, in the raw form:
    # "list-policy event {<ike>/<child> {child=<child> ike=<ike> mode=TRANSPORT ...".
    swanctl --list-pols --raw 2>/dev/null | awk -v OFS="$tab" '
        /^list-policy event/ {
            child = "-"; ike = "-"; mode = "-"
            for (i = 3; i <= NF; i++) {
                # The first field of the block has a brace in front: "{child=net".
                sub(/^\{/, "", $i); sub(/\}+$/, "", $i)
                if ($i ~ /^child=/) { child = substr($i, 7) }
                if ($i ~ /^ike=/) { ike = substr($i, 5) }
                if ($i ~ /^mode=/) { mode = substr($i, 6) }
            }
            print "ike-pol", ike, child, mode }'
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
if command -v openvpn >/dev/null 2>&1; then
    printf 'openvpn\t%s\n' "$(openvpn --version 2>/dev/null | sed -n '1s/^OpenVPN \([0-9][0-9.]*\).*/\1/p')"
    # One line per config file of the systemd units openvpn-server@ and openvpn-client@.
    # The script reads which key settings a file has. It reads no key file.
    for side in server client; do
        for conf in /etc/openvpn/"$side"/*.conf; do
            [ -f "$conf" ] || continue
            name=$(basename "$conf" .conf)
            setting() { grep -Eq "^[[:space:]]*(<$1>|$1[[:space:]])" "$conf" && echo yes || echo no; }
            unit="openvpn-$side@$name"
            active=no
            connected=unknown
            if systemctl is-active --quiet "$unit" 2>/dev/null; then
                active=yes
                since=$(systemctl show -p ActiveEnterTimestamp --value "$unit" 2>/dev/null)
                if [ "$side" = client ]; then
                    # The client prints this line when its connection is complete.
                    connected=no
                    journalctl -u "$unit" --no-pager -q --since "$since" 2>/dev/null \
                        | grep -q 'Initialization Sequence Completed' && connected=yes
                fi
            fi
            printf 'ovpn-conf\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$side" "$name" \
                "$(setting tls-crypt-v2)" "$(setting tls-crypt)" "$(setting tls-auth)" \
                "$active" "$connected"
        done
    done
fi
printf 'end\tok\n'
