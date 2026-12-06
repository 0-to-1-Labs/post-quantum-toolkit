"""Make real VPN tunnels between two test hosts (specs/12). Each key is made per run."""

from __future__ import annotations

import time

from pqtk_harness import Container

WG_NET = "10.9.0"
IKE_SECRET = "an-ike-psk-for-this-test-run-only"  # noqa: S105 - not a real credential


def address(host: Container) -> str:
    return host.inspect("{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}").strip()


def sh(host: Container, script: str, *, check: bool = True) -> str:
    return host.exec("sh", "-c", script, check=check).stdout


def make_wireguard(a: Container, b: Container, interface: str = "wg0") -> None:
    """A WireGuard tunnel with `wg-quick` and its systemd unit, and no pre-shared key."""
    public = {}
    for host in (a, b):
        sh(host, "umask 077; mkdir -p /etc/wireguard; wg genkey > /etc/wireguard/private")
        public[host.alias] = sh(host, "wg pubkey < /etc/wireguard/private").strip()
    for index, (host, peer) in enumerate(((a, b), (b, a)), start=1):
        conf = (
            "[Interface]\n"
            f"Address = {WG_NET}.{index}/24\n"
            "ListenPort = 51820\n"
            "PostUp = wg set %i private-key /etc/wireguard/private\n"
            "\n[Peer]\n"
            f"PublicKey = {public[peer.alias]}\n"
            f"AllowedIPs = {WG_NET}.{3 - index}/32\n"
            f"Endpoint = {address(peer)}:51820\n"
        )
        sh(
            host,
            f"umask 077; cat > /etc/wireguard/{interface}.conf <<'END'\n{conf}END\n"
            f"systemctl enable --now wg-quick@{interface}",
        )
    wait_ping(a, f"{WG_NET}.2", interface=interface)


def make_strongswan(a: Container, b: Container, name: str = "site") -> None:
    """An IKEv2 tunnel in transport mode with strongSwan and swanctl, and no PPK."""
    for host, peer, me, other in ((a, b, "a", "b"), (b, a, "b", "a")):
        conf = f"""connections {{
  {name} {{
    version = 2
    local_addrs = {address(host)}
    remote_addrs = {address(peer)}
    local {{
      auth = psk
      id = {me}
    }}
    remote {{
      auth = psk
      id = {other}
    }}
    children {{
      net {{
        mode = transport
        start_action = trap
      }}
    }}
  }}
}}
secrets {{
  ike-{name} {{
    secret = "{IKE_SECRET}"
    id-a = a
    id-b = b
  }}
}}
"""
        sh(
            host,
            f"umask 077; cat > /etc/swanctl/conf.d/{name}.conf <<'END'\n{conf}END\n"
            "systemctl restart strongswan; sleep 1; swanctl --load-all >/dev/null",
        )
    sh(a, "swanctl --initiate --child net >/dev/null 2>&1 || true")
    wait_ping(a, address(b))
    assert "ESTABLISHED" in sh(a, "swanctl --list-sas"), sh(a, "swanctl --list-sas")


def ping(host: Container, target: str, interface: str = "") -> bool:
    """One ping. For a tunnel address, give the tunnel interface: with no tunnel, a plain
    ping to such an address goes to the default gateway of the test network, and that one
    answers (seen 2026-12-06)."""
    bound = ["-I", interface] if interface else []
    return host.exec("ping", "-c", "1", "-W", "2", *bound, target, check=False).returncode == 0


def wait_ping(host: Container, target: str, timeout: float = 30, interface: str = "") -> None:
    deadline = time.monotonic() + timeout
    while not ping(host, target, interface):
        assert time.monotonic() < deadline, f"no answer from {target} through the tunnel"
        time.sleep(1)


OVPN_NET = "10.8.0"


def make_openvpn(server: Container, client: Container) -> None:
    """An OpenVPN tunnel with certificates and the systemd units of the package, and no
    `tls-crypt` key. Each key and certificate is made here, with openssl on the server."""
    sh(
        server,
        "set -e; umask 077; mkdir -p /root/pki && cd /root/pki;"
        " openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 2"
        "  -subj '/CN=test vpn ca' -keyout ca.key -out ca.crt 2>/dev/null;"
        " for name in server client; do"
        '  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/CN=$name"'
        "   -keyout $name.key -out $name.csr 2>/dev/null;"
        "  usage=serverAuth; [ $name = client ] && usage=clientAuth;"
        "  printf 'extendedKeyUsage=%s\\nkeyUsage=digitalSignature,keyAgreement\\n' $usage > ext;"
        "  openssl x509 -req -in $name.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2"
        "   -extfile ext -out $name.crt 2>/dev/null; done;"
        " cp ca.crt server.crt server.key /etc/openvpn/server/",
    )
    server_conf = (
        "dev tun\nproto udp\nport 1194\ntopology subnet\n"
        f"server {OVPN_NET}.0 255.255.255.0\n"
        "ca ca.crt\ncert server.crt\nkey server.key\ndh none\n"
        "keepalive 2 10\nverb 4\nstatus /run/openvpn-server/status.log 2\n"
    )
    sh(server, f"cat > /etc/openvpn/server/site.conf <<'END'\n{server_conf}END\n"
               "mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200;"
               "systemctl enable --now openvpn-server@site")  # fmt: skip
    for name in ("ca.crt", "client.crt", "client.key"):
        text = sh(server, f"cat /root/pki/{name}")
        sh(client, f"umask 077; cat > /etc/openvpn/client/{name} <<'END'\n{text}END\n")
    client_conf = (
        "client\ndev tun\nproto udp\n"
        f"remote {address(server)} 1194\n"
        "ca ca.crt\ncert client.crt\nkey client.key\nremote-cert-tls server\n"
        "nobind\nverb 4\nconnect-retry 2 4\n"
    )
    sh(client, f"cat > /etc/openvpn/client/site.conf <<'END'\n{client_conf}END\n"
               "mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200;"
               "systemctl enable --now openvpn-client@site")  # fmt: skip
    wait_ping(client, f"{OVPN_NET}.1", timeout=60)


NETWORKD = "/etc/systemd/network"


def make_wireguard_networkd(a: Container, b: Container, interface: str = "wg0") -> None:
    """A WireGuard tunnel that systemd-networkd manages (a .netdev and a .network file),
    and no pre-shared key. The key files belong to root and the group `systemd-network`."""
    public = {}
    for host in (a, b):
        sh(
            host,
            f"umask 027; wg genkey > {NETWORKD}/{interface}.key;"
            f" chown root:systemd-network {NETWORKD}/{interface}.key",
        )
        public[host.alias] = sh(host, f"wg pubkey < {NETWORKD}/{interface}.key").strip()
    for index, (host, peer) in enumerate(((a, b), (b, a)), start=1):
        netdev = (
            f"[NetDev]\nName={interface}\nKind=wireguard\n\n"
            f"[WireGuard]\nListenPort=51820\nPrivateKeyFile={NETWORKD}/{interface}.key\n\n"
            "[WireGuardPeer]\n"
            f"PublicKey={public[peer.alias]}\n"
            f"AllowedIPs={WG_NET}.{3 - index}/32\n"
            f"Endpoint={address(peer)}:51820\n"
        )
        network = f"[Match]\nName={interface}\n\n[Network]\nAddress={WG_NET}.{index}/24\n"
        sh(
            host,
            f"umask 027; cat > {NETWORKD}/{interface}.netdev <<'END'\n{netdev}END\n"
            f"cat > {NETWORKD}/{interface}.network <<'END'\n{network}END\n"
            f"chown root:systemd-network {NETWORKD}/{interface}.netdev;"
            # systemd-networkd must read the .network file; it holds no secret.
            f" chmod 644 {NETWORKD}/{interface}.network;"
            # The files are there before the first start of systemd-networkd, so it reads them.
            " systemctl enable --now systemd-networkd >/dev/null 2>&1",
        )
    wait_ping(a, f"{WG_NET}.2", timeout=60, interface=interface)
