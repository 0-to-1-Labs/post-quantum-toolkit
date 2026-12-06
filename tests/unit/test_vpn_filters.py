"""The report filters of the VPN playbooks (specs/12; VPN-R1, VPN-R11, VPN-R13)."""

import importlib.util
from types import ModuleType
from typing import Any

from pqtk_harness.versions import REPO_ROOT

PLUGIN = REPO_ROOT / "ansible" / "filter_plugins" / "pqtk_vpn.py"
SCRIPT = REPO_ROOT / "ansible" / "roles" / "pqtk_vpn_facts" / "files" / "pqtk-vpn-facts.sh"


def plugin() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pqtk_vpn", PLUGIN)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def facts(*lines: tuple[str, ...]) -> dict[str, Any]:
    text = "\n".join("\t".join(row) for row in (*lines, ("end", "ok"))) + "\n"
    result: dict[str, Any] = plugin().parse_facts(text)
    return result


WG = ("wg-peer", "wg0", "OWNKEY=", "PEERKEY1=", "no", "10.0.0.2:51820", "10.9.0.2/32", "1796535121",
      "wg-quick", "/etc/wireguard/wg0.conf")  # fmt: skip


def test_a_wireguard_peer_with_no_key_is_a_finding() -> None:
    host = facts(("wireguard", "v1.0"), WG)
    (peer,) = host["wireguard_peers"]
    assert peer["psk"] is False and peer["allowed_ips"] == ["10.9.0.2/32"]
    assert peer["key_exchange"] == "Curve25519"
    assert (peer["manager"], peer["config_path"]) == ("wg-quick", "/etc/wireguard/wg0.conf")
    other = facts((*WG[:8], "none", "-"))["wireguard_peers"][0]
    assert (other["manager"], other["config_path"]) == ("none", None)
    assert "no pre-shared key" in host["findings"][0]
    with_key = facts(("wireguard", "v1.0"), (*WG[:4], "yes", *WG[5:]))
    assert with_key["wireguard_peers"][0]["psk"] is True and with_key["findings"] == []


def test_an_optional_ppk_and_an_sa_with_no_ppk_are_findings() -> None:
    """VPN-R11: an optional PPK is not an end state."""
    none = facts(("strongswan", "6.0.1"), ("ike-conn", "site", "-", "no", "net"))
    assert none["ike_connections"][0] == {
        "connection": "site", "ppk_id": None, "ppk_required": False, "children": ["net"]
    }  # fmt: skip
    assert "no PPK" in none["findings"][0]
    optional = facts(
        ("ike-conn", "site", "pq1", "no", "net,dmz"),
        ("ike-sa", "site", "ESTABLISHED", "no", "CURVE_25519", "AES_GCM_16"),
    )
    assert optional["ike_connections"][0]["children"] == ["net", "dmz"]
    assert any("not required" in text for text in optional["findings"])
    assert any("ppk=yes is absent" in text for text in optional["findings"])
    good = facts(
        ("ike-conn", "site", "pq1", "yes", "net"),
        ("ike-pol", "site", "net", "TRANSPORT"),
        ("ike-sa", "site", "ESTABLISHED", "yes", "CURVE_25519", "AES_GCM_16"),
    )
    assert good["findings"] == []


def test_a_child_with_no_policy_for_a_tunnel_that_is_down_is_a_finding() -> None:
    """VPN-R17: with no trap or drop policy, the traffic of the child goes in clear."""
    conn = ("ike-conn", "site", "pq1", "yes", "net,dmz")
    sa = ("ike-sa", "site", "ESTABLISHED", "yes", "CURVE_25519", "AES_GCM_16")
    one = facts(conn, ("ike-pol", "site", "net", "TUNNEL"), sa)
    assert [text for text in one["findings"] if "goes in clear" in text] == [
        "IKEv2 connection site, child dmz: no policy holds its traffic while the tunnel is down. "
        "That traffic then goes in clear. Set start_action = trap for the child."
    ]
    # A PASS policy lets the traffic through: it is not a hold. A policy of another
    # connection does not count.
    weak = facts(conn, ("ike-pol", "site", "net", "PASS"), ("ike-pol", "other", "dmz", "DROP"), sa)
    assert len([text for text in weak["findings"] if "goes in clear" in text]) == 2


def test_output_that_stops_early_is_an_error() -> None:
    result: dict[str, Any] = plugin().parse_facts("wireguard\tv1.0\n")
    assert result["errors"] == ["the facts script did not finish"]


def test_the_table_names_the_kind_of_proof_and_the_limit() -> None:
    """VPN-R13, VPN-R10."""
    report = {
        "hosts": {
            "w": facts(("wireguard", "v1.0"), (*WG[:4], "yes", *WG[5:])),
            "x": facts(("wireguard", "v1.0"), (*WG[:4], "yes", *WG[5:7], "0", *WG[8:])),
            "s": facts(
                ("strongswan", "6.0.1"),
                ("ike-conn", "site", "pq1", "yes", "net"),
                ("ike-pol", "site", "net", "TRANSPORT"),
                ("ike-sa", "site", "ESTABLISHED", "yes", "CURVE_25519", "AES_GCM_16"),
            ),
            "t": facts(("strongswan", "6.0.1"), ("ike-conn", "site", "pq1", "no", "net")),
        }
    }
    table = plugin().report_table(report)
    rows = {line.split()[0]: line for line in table.splitlines()[2:6]}
    assert "yes (ppk=yes)" in rows["s"] and "required" in rows["s"]
    assert "optional" in rows["t"] and "not known: no IKE SA" in rows["t"]
    assert "yes (handshake)" in rows["w"]
    assert "not known: no handshake" in rows["x"]
    assert "does not protect the\nauthentication of a peer" in table
    assert "safe" not in table.lower()


def test_the_facts_script_prints_no_key_field() -> None:
    """VPN-R1, VPN-R4: the script never prints the pre-shared key field of the dump,
    and it has no command whose output is a key."""
    text = SCRIPT.read_text()
    assert "preshared-keys" not in text and "private-key" not in text
    assert "showconf" not in text and "--list-creds" not in text
    # The one place that reads the dump prints "yes" or "no" for the key field.
    assert '($2 == "(none)" ? "no" : "yes")' in text


def test_an_openvpn_config_with_no_key_or_a_shared_key_is_a_finding() -> None:
    """VPN-R15: the report says what tls-crypt-v2 does."""
    none = facts(("openvpn", "2.6.14"), ("ovpn-conf", "server", "site", "no", "no", "no", "yes",
                                         "unknown"))  # fmt: skip
    assert none["openvpn_configs"][0]["connected"] is None
    assert "no tls-crypt-v2 key" in none["findings"][0]
    shared = facts(("ovpn-conf", "client", "site", "no", "yes", "no", "yes", "yes"))
    assert "one key for each client" in shared["findings"][0]
    good = facts(("openvpn", "2.6.14"), ("ovpn-conf", "client", "site", "yes", "no", "no", "yes",
                                         "yes"))  # fmt: skip
    assert good["findings"] == []
    table = plugin().report_table({"hosts": {"c": good, "s": none}})
    assert "yes (connected)" in table and "hides the key exchange from a recorder" in table
