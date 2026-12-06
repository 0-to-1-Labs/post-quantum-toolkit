"""Filters for the VPN playbooks (specs/12).

The facts script on the host prints lines; these filters turn them into the report.
No key is in the facts: the script prints only whether a pre-shared key is set.
The filters run on the controller only.
"""

from __future__ import annotations

from typing import Any

# WireGuard has one fixed set of algorithms (wireguard.com/protocol): no setting changes it.
WIREGUARD_KEX = "Curve25519"
WIREGUARD_CIPHER = "ChaCha20-Poly1305"


def parse_facts(text: str) -> dict[str, Any]:
    """Turn the output of `pqtk-vpn-facts.sh` into the report entry of one host."""
    host: dict[str, Any] = {
        "wireguard": None,
        "strongswan": None,
        "openvpn": None,
        "openvpn_configs": [],
        "wireguard_peers": [],
        "ike_connections": [],
        "ike_sas": [],
        "ike_policies": [],
        "errors": [],
        "findings": [],
    }
    complete = False
    for raw in text.splitlines():
        fields = raw.rstrip("\r").split("\t")
        kind, rest = fields[0], fields[1:]
        if kind in ("wireguard", "strongswan", "openvpn") and rest:
            host[kind] = rest[0] or "unknown"
        elif kind == "wg-peer" and len(rest) == 9:
            host["wireguard_peers"].append({
                "interface": rest[0],
                "public_key": rest[1],
                "peer": rest[2],
                "psk": rest[3] == "yes",
                "endpoint": rest[4],
                "allowed_ips": rest[5].split(","),
                "latest_handshake": int(rest[6]) if rest[6].isdigit() else 0,
                # wg-quick, networkd, or none. The role covers the first two.
                "manager": rest[7],
                "config_path": None if rest[8] == "-" else rest[8],
                "key_exchange": WIREGUARD_KEX,
                "cipher": WIREGUARD_CIPHER,
            })  # fmt: skip
        elif kind == "ike-conn" and len(rest) == 4:
            host["ike_connections"].append({
                "connection": rest[0],
                "ppk_id": None if rest[1] == "-" else rest[1],
                "ppk_required": rest[2] == "yes",
                "children": [name for name in rest[3].split(",") if name],
            })  # fmt: skip
        elif kind == "ike-pol" and len(rest) == 3:
            host["ike_policies"].append({"connection": rest[0], "child": rest[1], "mode": rest[2]})
        elif kind == "ike-sa" and len(rest) == 5:
            host["ike_sas"].append({
                "connection": rest[0],
                "state": rest[1],
                "ppk": rest[2] == "yes",
                "key_exchange": rest[3],
                "cipher": rest[4],
            })  # fmt: skip
        elif kind == "ovpn-conf" and len(rest) == 7:
            host["openvpn_configs"].append({
                "side": rest[0],
                "name": rest[1],
                "tls_crypt_v2": rest[2] == "yes",
                "tls_crypt": rest[3] == "yes",
                "tls_auth": rest[4] == "yes",
                "active": rest[5] == "yes",
                "connected": None if rest[6] == "unknown" else rest[6] == "yes",
            })  # fmt: skip
        elif kind == "end":
            complete = True
    if not complete:
        host["errors"].append("the facts script did not finish")

    findings: list[str] = host["findings"]
    for peer in host["wireguard_peers"]:
        where = f"WireGuard {peer['interface']}, peer {peer['peer'][:8]}"
        if not peer["psk"]:
            findings.append(
                f"{where}: no pre-shared key. A recorded session has no protection against "
                "an attack on its classical key exchange."
            )
    for conn in host["ike_connections"]:
        where = f"IKEv2 connection {conn['connection']}"
        sas = [sa for sa in host["ike_sas"] if sa["connection"] == conn["connection"]]
        if not conn["ppk_id"]:
            findings.append(f"{where}: no PPK. The same is true as for a tunnel with no key.")
        elif not conn["ppk_required"]:
            findings.append(
                f"{where}: the PPK is not required. A peer with no PPK connects with no "
                "protection, and an attacker who can forge the authentication can remove the PPK."
            )
        for sa in sas:
            if conn["ppk_id"] and not sa["ppk"]:
                findings.append(f"{where}: an IKE SA is up with no PPK (ppk=yes is absent).")
        # With no trap or drop policy, the kernel sends the traffic of a child in clear
        # while no tunnel is up (tested 2026-12-06, transport mode). A PASS policy does not help.
        held = {
            policy["child"]
            for policy in host["ike_policies"]
            if policy["connection"] == conn["connection"] and policy["mode"] != "PASS"
        }
        for child in conn["children"]:
            if child not in held:
                findings.append(
                    f"{where}, child {child}: no policy holds its traffic while the tunnel is "
                    "down. That traffic then goes in clear. Set start_action = trap for the child."
                )
    for conf in host["openvpn_configs"]:
        where = f"OpenVPN {conf['side']} {conf['name']}"
        if conf["tls_crypt_v2"]:
            continue
        if conf["tls_crypt"]:
            findings.append(
                f"{where}: tls-crypt with one key for each client. A recorder who gets that "
                "key from one client can read the key exchange of each client."
            )
        else:
            findings.append(
                f"{where}: no tls-crypt-v2 key. A recorder sees the classical key exchange."
            )
    return host


def _protected(text: bool) -> str:
    return "yes" if text else "NO"


def report_table(report: dict[str, Any]) -> str:
    """The fleet report as plain text: one row per tunnel end, then the findings."""
    header = ("host", "protocol", "tunnel", "key set", "in use (proof)", "key exchange", "cipher")
    rows = [header]
    for name, host in sorted(report["hosts"].items()):
        for peer in host["wireguard_peers"]:
            # WireGuard has no field for "this session used the key". A handshake that
            # completed with a key set on this end is the proof: a peer with another key,
            # or with none, cannot complete it.
            proof = "no key"
            if peer["psk"]:
                proof = "yes (handshake)" if peer["latest_handshake"] else "not known: no handshake"
            rows.append((
                name, f"WireGuard {host['wireguard']}", f"{peer['interface']} {peer['peer'][:8]}",
                _protected(peer["psk"]), proof, peer["key_exchange"], peer["cipher"],
            ))  # fmt: skip
        for conn in host["ike_connections"]:
            sas = [sa for sa in host["ike_sas"] if sa["connection"] == conn["connection"]]
            if not conn["ppk_id"]:
                proof = "no key"
            elif not sas:
                proof = "not known: no IKE SA"
            elif all(sa["ppk"] for sa in sas):
                proof = "yes (ppk=yes)"
            else:
                proof = "NO"
            key = "NO" if not conn["ppk_id"] else "required" if conn["ppk_required"] else "optional"
            rows.append((
                name, f"strongSwan {host['strongswan']}", conn["connection"], key, proof,
                sas[0]["key_exchange"] if sas else "-", sas[0]["cipher"] if sas else "-",
            ))  # fmt: skip
        for conf in host["openvpn_configs"]:
            key = "v2" if conf["tls_crypt_v2"] else "shared" if conf["tls_crypt"] else "NO"
            # OpenVPN has no field for "the key is in use". A peer with no key, or with
            # another one, cannot connect; so a connection with the key set is the proof.
            if not conf["tls_crypt_v2"]:
                proof = "no key"
            elif conf["connected"]:
                proof = "yes (connected)"
            elif conf["side"] == "server" and conf["active"]:
                proof = "see the client end"
            else:
                proof = "not known: no connection"
            rows.append((
                name, f"OpenVPN {host['openvpn']}", f"{conf['side']} {conf['name']}", key, proof,
                "TLS", "see the config",
            ))  # fmt: skip
    widths = [max(len(row[index]) for row in rows) for index in range(len(header))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
             for row in rows]  # fmt: skip
    lines.insert(1, "  ".join("-" * width for width in widths))
    lines.append("")
    for name, host in sorted(report["hosts"].items()):
        for finding in [*host["findings"], *(f"error: {text}" for text in host["errors"])]:
            lines.append(f"{name}: {finding}")
    lines += [
        "",
        "OpenVPN: a tls-crypt-v2 key hides the key exchange from a recorder. It does not go",
        "into the session keys, as the key of WireGuard and the PPK of IKEv2 do.",
        "A pre-shared key protects the secrecy of a recorded session. It does not protect the",
        "authentication of a peer, and it gives no protection after the key itself leaks.",
    ]
    return "\n".join(lines) + "\n"


class FilterModule:
    """The Ansible entry point."""

    def filters(self) -> dict[str, Any]:
        return {"pqtk_vpn_facts": parse_facts, "pqtk_vpn_table": report_table}
