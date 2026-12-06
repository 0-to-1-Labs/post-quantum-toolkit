"""Spec 12: a pre-shared key for a WireGuard tunnel that systemd-networkd manages (VPN-R18).

The tests run in the order of the file. A handshake with a new key can take two minutes.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.versions import REPO_ROOT
from tests.e2e import vpn_tunnels as vpn
from tests.e2e.test_ssh_harden import recap

IMAGE = "pqtk-vpn-host:dev"
PEER = "10.9.0.2"
NETDEV = "/etc/systemd/network/wg0.netdev"
KEY_FILE = "ls /etc/systemd/network/pqtk-wg0-*.psk"
ARGS = ("-e", "pqtk_vpn_a=na", "-e", "pqtk_vpn_b=nb",
        "-e", "pqtk_vpn_vault_password_file=/work/vault-pass")  # fmt: skip


@pytest.fixture(scope="module")
def ends(harness: Harness, ansible_image: str) -> Iterator[tuple[Container, Container]]:
    docker("build", "-q", "-f", str(REPO_ROOT / "tools" / "vpn-host" / "Dockerfile"), "-t", IMAGE,
           str(REPO_ROOT / "tools" / "vpn-host"), timeout=1800)  # fmt: skip
    a = harness.start_ssh_host(IMAGE, "na")
    b = harness.start_ssh_host(IMAGE, "nb")
    vpn.make_wireguard_networkd(a, b)
    harness.ansible_shell(
        "printf 'the-vault-password-of-this-run' > vault-pass; chmod 600 vault-pass"
    )
    yield a, b


def test_assess_names_the_manager_of_the_interface(
    harness: Harness, ends: tuple[Container, Container]
) -> None:
    harness.ansible_playbook("vpn-assess.yml", ["na", "nb"])
    report = json.loads(harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
    for name in ("na", "nb"):
        (peer,) = report["hosts"][name]["wireguard_peers"]
        assert (peer["manager"], peer["config_path"], peer["psk"]) == ("networkd", NETDEV, False)


def test_apply_sets_the_key_and_the_netdev_file_names_its_file(
    harness: Harness, ends: tuple[Container, Container]
) -> None:
    started = int(time.time())
    out = harness.ansible_playbook("vpn-psk-wireguard.yml", ["na", "nb"], *ARGS).stdout
    rows = recap(out)
    assert rows["na"]["failed"] == 0 and rows["nb"]["failed"] == 0
    keys = [vpn.sh(host, f"cat $({KEY_FILE})").strip() for host in ends]
    assert keys[0] == keys[1] and re.fullmatch(r"[A-Za-z0-9+/]{43}=", keys[0])
    assert keys[0] not in out
    for host in ends:
        assert "preshared key: (hidden)" in vpn.sh(host, "wg show wg0")
        assert int(vpn.sh(host, "wg show wg0 latest-handshakes").split()[1]) > started
        # systemd-networkd runs as the user `systemd-network`: the group can read the file.
        assert (
            vpn.sh(host, f"stat -c '%a %U %G' $({KEY_FILE})").strip() == "640 root systemd-network"
        )
        netdev = vpn.sh(host, f"cat {NETDEV}")
        assert keys[0] not in netdev
        # One line, in the section of the peer, after its PublicKey line.
        assert netdev.count("PresharedKeyFile=/etc/systemd/network/pqtk-wg0-") == 1
        lines = netdev.splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith("PublicKey="))
        assert lines[index + 1].startswith("PresharedKeyFile="), netdev
        assert vpn.sh(host, f"stat -c '%a %U %G' {NETDEV}").strip() == "640 root systemd-network"
    assert vpn.ping(ends[0], PEER, "wg0")
    again = recap(harness.ansible_playbook("vpn-psk-wireguard.yml", ["na", "nb"], *ARGS).stdout)
    assert all(row["changed"] == 0 and row["failed"] == 0 for row in again.values())


def test_the_key_stays_after_a_restart_of_both_hosts(ends: tuple[Container, Container]) -> None:
    """systemd-networkd reads the key file when it makes the interface at the start."""
    for host in ends:
        docker("restart", host.name, timeout=120)
    deadline = time.monotonic() + 120
    while True:
        states = [
            host.exec("sh", "-c", "wg show wg0 2>/dev/null | grep -c 'preshared key'", check=False)
            for host in ends
        ]
        if all(state.stdout.strip() == "1" for state in states):
            break
        assert time.monotonic() < deadline, "no pre-shared key after the restart"
        time.sleep(3)
    vpn.wait_ping(ends[0], PEER, timeout=60, interface="wg0")
