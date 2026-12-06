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
    wait_ping(a, f"{WG_NET}.2")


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


def ping(host: Container, target: str) -> bool:
    return host.exec("ping", "-c", "1", "-W", "2", target, check=False).returncode == 0


def wait_ping(host: Container, target: str, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while not ping(host, target):
        assert time.monotonic() < deadline, f"no answer from {target} through the tunnel"
        time.sleep(1)
