"""Spec 12: a pre-shared key for a real WireGuard tunnel (VPN-R1 to VPN-R9).

Two systemd containers hold a tunnel that `wg-quick` manages. The tests run in the order
of the file. A handshake with a new key can take two minutes, so this file is slow.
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
VAULT = "pqtk-vpn-keys/wireguard-wa-wb-wg0.vault"
ARGS = ("-e", "pqtk_vpn_a=wa", "-e", "pqtk_vpn_b=wb",
        "-e", "pqtk_vpn_vault_password_file=/work/vault-pass")  # fmt: skip
KEY_FILE = "ls /etc/wireguard/pqtk-wg0-*.psk"


class Tunnel:
    def __init__(self, harness: Harness, a: Container, b: Container) -> None:
        self.harness, self.a, self.b = harness, a, b

    def play(self, *args: str, check: bool = True) -> str:
        return self.harness.ansible_playbook(
            "vpn-psk-wireguard.yml", ["wa", "wb"], *ARGS, *args, check=check
        ).stdout

    def key(self, host: Container) -> str:
        return vpn.sh(host, f"cat $({KEY_FILE})").strip()

    def has_psk(self, host: Container) -> bool:
        return "preshared key: (hidden)" in vpn.sh(host, "wg show wg0")

    def handshake(self, host: Container) -> int:
        return int(vpn.sh(host, "wg show wg0 latest-handshakes").split()[1])


@pytest.fixture(scope="module")
def tunnel(harness: Harness, ansible_image: str) -> Iterator[Tunnel]:
    docker("build", "-q", "-f", str(REPO_ROOT / "tools" / "vpn-host" / "Dockerfile"), "-t", IMAGE,
           str(REPO_ROOT / "tools" / "vpn-host"), timeout=1800)  # fmt: skip
    a = harness.start_ssh_host(IMAGE, "wa")
    b = harness.start_ssh_host(IMAGE, "wb")
    vpn.make_wireguard(a, b)
    harness.ansible_shell(
        "printf 'the-vault-password-of-this-run' > vault-pass; chmod 600 vault-pass"
    )
    yield Tunnel(harness, a, b)


def test_assess_reports_no_key_and_prints_none(tunnel: Tunnel) -> None:
    """VPN-R1."""
    out = tunnel.harness.ansible_playbook("vpn-assess.yml", ["wa", "wb"]).stdout
    report = json.loads(tunnel.harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
    for name, host in (("wa", tunnel.a), ("wb", tunnel.b)):
        (peer,) = report["hosts"][name]["wireguard_peers"]
        assert peer["psk"] is False and peer["interface"] == "wg0"
        assert peer["manager"] == "wg-quick"
        assert peer["key_exchange"] == "Curve25519"
        assert any("no pre-shared key" in text for text in report["hosts"][name]["findings"])
        # No private key of the host is in the output or in the report.
        private = vpn.sh(host, "cat /etc/wireguard/private").strip()
        assert private not in out and private not in json.dumps(report)


def test_check_mode_shows_the_change_and_makes_none(tunnel: Tunnel) -> None:
    """VPN-R9."""
    before = vpn.sh(tunnel.a, "sha256sum /etc/wireguard/*; wg show wg0 | grep -c preshared; true")
    out = tunnel.play("--check")
    rows = recap(out)
    assert rows["wa"]["changed"] == 1 and rows["wb"]["changed"] == 1 and rows["wa"]["failed"] == 0
    assert "The role sets a new pre-shared key" in out
    assert vpn.sh(
        tunnel.a, "sha256sum /etc/wireguard/*; wg show wg0 | grep -c preshared; true"
    ) == (before)
    assert tunnel.harness.ansible_shell(f"ls {VAULT}", check=False).returncode != 0


def test_apply_sets_the_key_on_both_ends_and_proves_it(tunnel: Tunnel) -> None:
    """VPN-R2 to VPN-R5: the key, its files, the proof by a handshake, no key in the output."""
    started = int(time.time())
    out = tunnel.play()
    rows = recap(out)
    assert rows["wa"]["failed"] == 0 and rows["wb"]["failed"] == 0
    key = tunnel.key(tunnel.a)
    # A key of `wg genpsk`: 32 bytes in base64. Both ends have the same one.
    assert re.fullmatch(r"[A-Za-z0-9+/]{43}=", key) and tunnel.key(tunnel.b) == key
    for host in (tunnel.a, tunnel.b):
        assert tunnel.has_psk(host)
        # The proof: a handshake that is newer than the start of the run.
        assert tunnel.handshake(host) > started
        assert vpn.sh(host, f"stat -c '%a %U' $({KEY_FILE})").strip() == "600 root"
        conf = vpn.sh(host, "cat /etc/wireguard/wg0.conf")
        assert key not in conf and "preshared-key /etc/wireguard/pqtk-wg0-" in conf
        timer = host.exec("systemctl", "is-active", "pqtk-vpn-revert-wg0.timer", check=False)
        assert timer.stdout.strip() == "inactive"
    assert vpn.ping(tunnel.a, PEER, "wg0")
    assert "a handshake completed" in out
    # VPN-R4: the key is in no output, and the file on the controller is encrypted.
    assert key not in out
    vault = tunnel.harness.ansible_shell(f"cat {VAULT}; stat -c %a {VAULT}").stdout
    assert (
        vault.startswith("$ANSIBLE_VAULT;") and key not in vault and vault.strip().endswith("600")
    )
    # The key stays after a restart of the interface: wg-quick loads the file.
    vpn.sh(tunnel.a, "systemctl restart wg-quick@wg0")
    assert tunnel.has_psk(tunnel.a)
    vpn.wait_ping(tunnel.a, PEER, interface="wg0")


def test_assess_shows_the_key_as_set_and_never_prints_it(tunnel: Tunnel) -> None:
    key = tunnel.key(tunnel.a)
    out = tunnel.harness.ansible_playbook("vpn-assess.yml", ["wa", "wb"]).stdout
    files = tunnel.harness.ansible_shell("cat pqtk-vpn-report.json pqtk-vpn-report.txt").stdout
    assert key not in out and key not in files
    report = json.loads(tunnel.harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
    for name in ("wa", "wb"):
        assert report["hosts"][name]["wireguard_peers"][0]["psk"] is True
        assert report["hosts"][name]["findings"] == []
    assert "yes (handshake)" in files
    assert "does not protect the\nauthentication of a peer" in files


def test_a_second_run_reads_the_vault_file_and_changes_nothing(tunnel: Tunnel) -> None:
    key = tunnel.key(tunnel.a)
    rows = recap(tunnel.play())
    assert all(row["changed"] == 0 and row["failed"] == 0 for row in rows.values())
    assert tunnel.key(tunnel.a) == key


def test_another_key_on_one_end_stops_the_tunnel(tunnel: Tunnel) -> None:
    """VPN-R6: the negative test. The session from before lives on for up to three minutes."""
    good = tunnel.key(tunnel.b)
    vpn.sh(tunnel.b, "umask 077; wg genpsk > /tmp/other.psk;"
           " wg set wg0 peer $(wg show wg0 peers) preshared-key /tmp/other.psk")  # fmt: skip
    try:
        deadline = time.monotonic() + 230
        while vpn.ping(tunnel.a, PEER, "wg0"):
            assert time.monotonic() < deadline, "the tunnel still passes traffic with two keys"
            time.sleep(5)
        last = tunnel.handshake(tunnel.a)
        time.sleep(15)
        assert tunnel.handshake(tunnel.a) == last and not vpn.ping(tunnel.a, PEER, "wg0")
    finally:
        vpn.sh(tunnel.b, f"wg set wg0 peer $(wg show wg0 peers) preshared-key $({KEY_FILE});"
               " rm -f /tmp/other.psk")  # fmt: skip
    assert tunnel.key(tunnel.b) == good
    vpn.wait_ping(tunnel.a, PEER, timeout=30, interface="wg0")


def test_rotate_replaces_the_key_with_no_interruption(tunnel: Tunnel) -> None:
    """VPN-R7: a ping each second through the complete rotation."""
    old = tunnel.key(tunnel.a)
    pings = tunnel.a.exec(
        "sh", "-c", f"nohup ping -I wg0 -i 1 -c 150 -W 1 {PEER} > /tmp/pings 2>&1 &"
    )
    assert pings.returncode == 0
    out = tunnel.play("-e", "pqtk_vpn_action=rotate")
    assert recap(out)["wa"]["failed"] == 0
    new = tunnel.key(tunnel.a)
    assert new != old and tunnel.key(tunnel.b) == new and new not in out and old not in out
    deadline = time.monotonic() + 60
    while "packets transmitted" not in vpn.sh(tunnel.a, "cat /tmp/pings"):
        assert time.monotonic() < deadline
        time.sleep(2)
    summary = re.search(
        r"(\d+) packets transmitted, (\d+) received", vpn.sh(tunnel.a, "cat /tmp/pings")
    )
    assert summary and summary.group(1) == summary.group(2), summary
    # The earlier key is in a second Vault file, for a way back.
    assert tunnel.harness.ansible_shell(f"head -c 14 {VAULT}.previous").stdout == "$ANSIBLE_VAULT"


def test_no_proof_in_time_puts_the_old_key_back_on_each_end(tunnel: Tunnel) -> None:
    """VPN-R8: the playbook stops after the change, as a lost controller does. The timer of
    each end restores the key from before, and the tunnel passes traffic again."""
    old = tunnel.key(tunnel.a)
    out = tunnel.play("-e", "pqtk_vpn_action=rotate", "--skip-tags", "pqtk_vpn_confirm",
                      "-e", "pqtk_vpn_confirm_seconds=10")  # fmt: skip
    assert recap(out)["wa"]["failed"] == 0
    assert tunnel.key(tunnel.a) != old
    deadline = time.monotonic() + 90
    while tunnel.key(tunnel.a) != old or tunnel.key(tunnel.b) != old:
        assert time.monotonic() < deadline, "the timer did not restore the key"
        time.sleep(3)
    vpn.wait_ping(tunnel.a, PEER, timeout=200, interface="wg0")
    # The Vault file has the key that the tunnel uses: the run did not save the lost one.
    rows = recap(tunnel.play())
    assert all(row["changed"] == 0 for row in rows.values())
