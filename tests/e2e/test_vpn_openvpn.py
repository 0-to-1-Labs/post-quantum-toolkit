"""Spec 12: tls-crypt-v2 keys for a real OpenVPN tunnel (VPN-R1 to VPN-R9, VPN-R14).

Two systemd containers hold a tunnel with one server and one client, with the systemd
units of the package. The tests run in the order of the file.
The truth for "connected" is the client's own line "Initialization Sequence Completed"
after the start of its unit, and a ping that is bound to the tunnel interface.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.versions import REPO_ROOT
from tests.e2e import vpn_tunnels as vpn
from tests.e2e.test_ssh_harden import recap

IMAGE = "pqtk-vpn-host:dev"
VAULT = "pqtk-vpn-keys/openvpn-os-oc-site.vault"
ARGS = ("-e", "pqtk_vpn_a=os", "-e", "pqtk_vpn_b=oc", "-e", "pqtk_vpn_server_config=site",
        "-e", "pqtk_vpn_client_config=site",
        "-e", "pqtk_vpn_vault_password_file=/work/vault-pass")  # fmt: skip
SERVER_KEY = "/etc/openvpn/server/pqtk-site-tls-crypt-v2.key"
CLIENT_KEY = "/etc/openvpn/client/pqtk-site-tls-crypt-v2.key"
CONNECTED = (
    "since=$(systemctl show -p ActiveEnterTimestamp --value openvpn-client@site);"
    ' journalctl -u openvpn-client@site --no-pager -q --since "$since"'
    " | grep -c 'Initialization Sequence Completed'; true"
)


def body(key_file_text: str) -> str:
    """The key itself: the lines between the BEGIN and the END line, as one text."""
    lines = [line for line in key_file_text.splitlines() if line and not line.startswith("-----")]
    return "".join(lines)


class Tunnel:
    def __init__(self, harness: Harness, server: Container, client: Container) -> None:
        self.harness, self.server, self.client = harness, server, client

    def play(self, *args: str, check: bool = True) -> str:
        return self.harness.ansible_playbook(
            "vpn-psk-openvpn.yml", ["os", "oc"], *ARGS, *args, check=check
        ).stdout

    def connected(self) -> bool:
        if vpn.sh(self.client, CONNECTED).strip() in ("", "0"):
            return False
        ping = self.client.exec("ping", "-c", "1", "-W", "2", "-I", "tun0", f"{vpn.OVPN_NET}.1",
                                check=False)  # fmt: skip
        return ping.returncode == 0

    def wait_connected(self, timeout: float = 60) -> None:
        deadline = time.monotonic() + timeout
        while not self.connected():
            assert time.monotonic() < deadline, vpn.sh(
                self.client, "journalctl -u openvpn-client@site --no-pager -n 15"
            )
            time.sleep(2)

    def stays_out(self, seconds: float = 20) -> bool:
        """True when the client does not connect in the time."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.connected():
                return False
            time.sleep(2)
        return True

    def keys(self) -> tuple[str, str]:
        return body(vpn.sh(self.server, f"cat {SERVER_KEY}")), body(
            vpn.sh(self.client, f"cat {CLIENT_KEY}")
        )


@pytest.fixture(scope="module")
def tunnel(harness: Harness, ansible_image: str) -> Iterator[Tunnel]:
    docker("build", "-q", "-f", str(REPO_ROOT / "tools" / "vpn-host" / "Dockerfile"), "-t", IMAGE,
           str(REPO_ROOT / "tools" / "vpn-host"), timeout=1800)  # fmt: skip
    server = harness.start_ssh_host(IMAGE, "os")
    client = harness.start_ssh_host(IMAGE, "oc")
    vpn.make_openvpn(server, client)
    harness.ansible_shell(
        "printf 'the-vault-password-of-this-run' > vault-pass; chmod 600 vault-pass"
    )
    made = Tunnel(harness, server, client)
    made.wait_connected()
    yield made


def test_assess_reports_no_key(tunnel: Tunnel) -> None:
    """VPN-R1."""
    tunnel.harness.ansible_playbook("vpn-assess.yml", ["os", "oc"])
    report = json.loads(tunnel.harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
    (server,) = report["hosts"]["os"]["openvpn_configs"]
    (client,) = report["hosts"]["oc"]["openvpn_configs"]
    assert report["hosts"]["os"]["openvpn"].startswith("2.6")
    assert (server["side"], server["name"], server["tls_crypt_v2"], server["active"]) == (
        "server", "site", False, True,
    )  # fmt: skip
    assert (client["side"], client["tls_crypt_v2"], client["connected"]) == ("client", False, True)
    for name in ("os", "oc"):
        assert any("no tls-crypt-v2 key" in text for text in report["hosts"][name]["findings"])


def test_check_mode_shows_the_change_and_makes_none(tunnel: Tunnel) -> None:
    """VPN-R9."""
    before = vpn.sh(tunnel.client, "sha256sum /etc/openvpn/client/*") + vpn.sh(
        tunnel.client, CONNECTED
    )
    out = tunnel.play("--check")
    rows = recap(out)
    assert rows["os"]["changed"] == 1 and rows["oc"]["changed"] == 1 and rows["os"]["failed"] == 0
    assert "The tunnel is down for that time" in out
    after = vpn.sh(tunnel.client, "sha256sum /etc/openvpn/client/*") + vpn.sh(
        tunnel.client, CONNECTED
    )
    assert after == before
    assert tunnel.server.exec("test", "-e", SERVER_KEY, check=False).returncode != 0


def test_apply_sets_the_keys_on_both_ends_and_the_client_connects(tunnel: Tunnel) -> None:
    """VPN-R2 to VPN-R5."""
    out = tunnel.play()
    rows = recap(out)
    assert rows["os"]["failed"] == 0 and rows["oc"]["failed"] == 0
    server_key, client_key = tunnel.keys()
    assert len(server_key) > 100 and len(client_key) > 100 and server_key != client_key
    assert "tls-crypt-v2 server key" in vpn.sh(tunnel.server, f"head -1 {SERVER_KEY}")
    assert "tls-crypt-v2 client key" in vpn.sh(tunnel.client, f"head -1 {CLIENT_KEY}")
    for host, path, side in (
        (tunnel.server, SERVER_KEY, "server"),
        (tunnel.client, CLIENT_KEY, "client"),
    ):
        assert vpn.sh(host, f"stat -c '%a %U' {path}").strip() == "600 root"
        assert f"tls-crypt-v2 {path}" in vpn.sh(host, f"cat /etc/openvpn/{side}/site.conf")
        timer = host.exec(
            "systemctl", "is-active", "pqtk-vpn-revert-openvpn-site.timer", check=False
        )
        assert timer.stdout.strip() == "inactive"
    # The server key is on the server only, and the client key on the client only.
    assert tunnel.client.exec("grep", "-rl", "tls-crypt-v2 server key", "/etc/openvpn",
                              check=False).stdout == ""  # fmt: skip
    tunnel.wait_connected()
    # VPN-R4: no key is in the output, and the file on the controller is encrypted.
    for key in (server_key, client_key):
        assert key[:60] not in out and key[-60:] not in out
    vault = tunnel.harness.ansible_shell(f"cat {VAULT}").stdout
    assert vault.startswith("$ANSIBLE_VAULT;") and server_key[:60] not in vault


def test_assess_shows_the_key_and_the_proof(tunnel: Tunnel) -> None:
    server_key, client_key = tunnel.keys()
    out = tunnel.harness.ansible_playbook("vpn-assess.yml", ["os", "oc"]).stdout
    files = tunnel.harness.ansible_shell("cat pqtk-vpn-report.json pqtk-vpn-report.txt").stdout
    for key in (server_key, client_key):
        assert key[:60] not in out and key[:60] not in files
    report = json.loads(tunnel.harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
    assert report["hosts"]["os"]["findings"] == [] and report["hosts"]["oc"]["findings"] == []
    assert "yes (connected)" in files
    assert "hides the key exchange from a recorder" in files


def test_a_second_run_reads_the_vault_file_and_changes_nothing(tunnel: Tunnel) -> None:
    keys = tunnel.keys()
    rows = recap(tunnel.play())
    assert all(row["changed"] == 0 and row["failed"] == 0 for row in rows.values())
    assert tunnel.keys() == keys


def test_a_client_with_no_key_or_another_key_does_not_connect(tunnel: Tunnel) -> None:
    """VPN-R6: tls-crypt-v2 fails closed."""
    vpn.sh(
        tunnel.client,
        f"cp -p {CLIENT_KEY} /root/key.keep; cp -p /etc/openvpn/client/site.conf /root/conf.keep",
    )
    try:
        # A key of another server key.
        vpn.sh(tunnel.client, "umask 077; openvpn --genkey tls-crypt-v2-server /root/other.key;"
               f" openvpn --tls-crypt-v2 /root/other.key --genkey tls-crypt-v2-client {CLIENT_KEY};"
               " systemctl restart openvpn-client@site")  # fmt: skip
        assert tunnel.stays_out()
        assert "client key authentication error" in vpn.sh(
            tunnel.server, "journalctl -u openvpn-server@site --no-pager -n 60"
        )
        # No key at all.
        vpn.sh(tunnel.client, "sed -i '/tls-crypt-v2/d' /etc/openvpn/client/site.conf;"
               " systemctl restart openvpn-client@site")  # fmt: skip
        assert tunnel.stays_out()
    finally:
        vpn.sh(tunnel.client, f"cp -p /root/key.keep {CLIENT_KEY}; cp -p /root/conf.keep"
               " /etc/openvpn/client/site.conf; rm -f /root/other.key;"
               " systemctl restart openvpn-client@site")  # fmt: skip
    tunnel.wait_connected()


def test_rotate_makes_new_keys_and_the_old_client_key_stops_to_work(tunnel: Tunnel) -> None:
    """VPN-R7, VPN-R14: a new server key, so the earlier client key is of no use."""
    old_server, old_client = tunnel.keys()
    out = tunnel.play("-e", "pqtk_vpn_action=rotate")
    assert recap(out)["os"]["failed"] == 0
    new_server, new_client = tunnel.keys()
    assert new_server != old_server and new_client != old_client
    assert "The client connected again" in out
    tunnel.wait_connected()
    assert tunnel.harness.ansible_shell(f"head -c 14 {VAULT}.previous").stdout == "$ANSIBLE_VAULT"
    # The earlier client key, in place again: the server refuses it.
    vpn.sh(tunnel.client, f"cp -p {CLIENT_KEY} /root/key.new; cp -p /root/key.keep {CLIENT_KEY};"
           " systemctl restart openvpn-client@site")  # fmt: skip
    try:
        assert tunnel.stays_out()
    finally:
        vpn.sh(
            tunnel.client,
            f"cp -p /root/key.new {CLIENT_KEY}; systemctl restart openvpn-client@site",
        )
    tunnel.wait_connected()


def test_no_proof_in_time_puts_the_old_keys_back_on_each_end(tunnel: Tunnel) -> None:
    """VPN-R8."""
    old = tunnel.keys()
    out = tunnel.play("-e", "pqtk_vpn_action=rotate", "--skip-tags", "pqtk_vpn_confirm",
                      "-e", "pqtk_vpn_confirm_seconds=5")  # fmt: skip
    assert recap(out)["os"]["failed"] == 0
    assert tunnel.keys() != old
    deadline = time.monotonic() + 90
    while tunnel.keys() != old:
        assert time.monotonic() < deadline, "the timer did not restore the keys"
        time.sleep(3)
    tunnel.wait_connected(timeout=90)
    rows = recap(tunnel.play())
    assert all(row["changed"] == 0 for row in rows.values())


def test_the_revert_survives_a_restart_of_one_end(tunnel: Tunnel) -> None:
    """VPN-R16: the client host restarts in the window, with the new key on its disk. Its
    timer is on disk also; after it ran on both ends, the tunnel has the keys from before."""
    old = tunnel.keys()
    out = tunnel.play("-e", "pqtk_vpn_action=rotate", "--skip-tags", "pqtk_vpn_confirm",
                      "-e", "pqtk_vpn_confirm_seconds=20")  # fmt: skip
    assert recap(out)["os"]["failed"] == 0
    assert tunnel.keys() != old
    docker("restart", tunnel.client.name, timeout=120)
    deadline = time.monotonic() + 180
    while True:
        state = tunnel.client.exec("sh", "-c", f"cat {CLIENT_KEY}", check=False)
        if state.returncode == 0 and body(state.stdout) == old[1] and tunnel.keys() == old:
            break
        assert time.monotonic() < deadline, "the timer did not restore the keys after the restart"
        time.sleep(3)
    vpn.sh(tunnel.client, "mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200;"
           " systemctl restart openvpn-client@site")  # fmt: skip
    tunnel.wait_connected(timeout=90)
    left = vpn.sh(tunnel.client, "ls /etc/systemd/system | grep -c pqtk-vpn-revert; true")
    assert left.strip() == "0"


def test_a_config_with_a_shared_tls_crypt_key_stops_the_role(tunnel: Tunnel) -> None:
    """The role does not plan the move of a fleet from one shared key."""
    before = tunnel.keys()
    vpn.sh(
        tunnel.server,
        "sed -i '1i tls-crypt /etc/openvpn/server/shared.key' /etc/openvpn/server/site.conf",
    )
    try:
        out = tunnel.play("-e", "pqtk_vpn_action=rotate", check=False)
        assert "has a tls-crypt or tls-auth setting" in out
        assert recap(out)["os"]["failed"] == 1
        assert tunnel.keys() == before
    finally:
        vpn.sh(tunnel.server, "sed -i '/^tls-crypt \\/etc/d' /etc/openvpn/server/site.conf")
