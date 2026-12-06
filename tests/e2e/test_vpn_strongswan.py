"""Spec 12: a PPK (RFC 8784) for a real strongSwan IKEv2 tunnel (VPN-R1 to VPN-R9).

Two systemd containers hold a tunnel in transport mode that swanctl manages.
The tests run in the order of the file.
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
VAULT = "pqtk-vpn-keys/strongswan-sa-sb-site.vault"
PPK_FILE = "/etc/swanctl/conf.d/pqtk-ppk-site.conf"
ARGS = ("-e", "pqtk_vpn_a=sa", "-e", "pqtk_vpn_b=sb", "-e", "pqtk_vpn_connection=site",
        "-e", "pqtk_vpn_vault_password_file=/work/vault-pass")  # fmt: skip
SAS = "swanctl --list-sas --raw 2>/dev/null"
CONNS = "swanctl --list-conns 2>/dev/null"


class Tunnel:
    def __init__(self, harness: Harness, a: Container, b: Container) -> None:
        self.harness, self.a, self.b = harness, a, b
        self.peer = vpn.address(b)

    def play(self, *args: str, check: bool = True) -> str:
        return self.harness.ansible_playbook(
            "vpn-psk-strongswan.yml", ["sa", "sb"], *ARGS, *args, check=check
        ).stdout

    def secret(self, host: Container) -> str:
        return vpn.sh(host, f"sed -n 's/^ *secret = 0x//p' {PPK_FILE}").strip()

    def ppk_id(self, host: Container) -> str:
        return vpn.sh(host, f"sed -n 's/^ *ppk_id = //p' {PPK_FILE}").strip()

    def uses_ppk(self, host: Container) -> bool:
        """The runtime proof: each IKE SA of the connection has `ppk=yes`.

        After the revert timers, both ends start the connection at the same moment, and two
        IKE SAs can stay (seen 2026-12-06). Each one has the PPK.
        """
        raw = vpn.sh(host, SAS)
        return raw.count("list-sa event") >= 1 and raw.count("list-sa event") == raw.count(
            "ppk=yes"
        )

    def wait_ppk(self, timeout: float = 90) -> None:
        deadline = time.monotonic() + timeout
        while not (self.uses_ppk(self.a) and self.uses_ppk(self.b)):
            assert time.monotonic() < deadline, vpn.sh(self.a, SAS)
            time.sleep(2)


@pytest.fixture(scope="module")
def tunnel(harness: Harness, ansible_image: str) -> Iterator[Tunnel]:
    docker("build", "-q", "-f", str(REPO_ROOT / "tools" / "vpn-host" / "Dockerfile"), "-t", IMAGE,
           str(REPO_ROOT / "tools" / "vpn-host"), timeout=1800)  # fmt: skip
    a = harness.start_ssh_host(IMAGE, "sa")
    b = harness.start_ssh_host(IMAGE, "sb")
    vpn.make_strongswan(a, b)
    harness.ansible_shell(
        "printf 'the-vault-password-of-this-run' > vault-pass; chmod 600 vault-pass"
    )
    yield Tunnel(harness, a, b)


def test_assess_reports_no_ppk(tunnel: Tunnel) -> None:
    """VPN-R1."""
    out = tunnel.harness.ansible_playbook("vpn-assess.yml", ["sa", "sb"]).stdout
    report = json.loads(tunnel.harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
    for name in ("sa", "sb"):
        entry = report["hosts"][name]
        assert entry["strongswan"].startswith("6.")
        (conn,) = entry["ike_connections"]
        assert conn == {"connection": "site", "ppk_id": None, "ppk_required": False,
                        "children": ["net"]}  # fmt: skip
        (sa,) = entry["ike_sas"]
        assert sa["state"] == "ESTABLISHED" and sa["ppk"] is False and sa["key_exchange"] != "-"
        assert any("no PPK" in text for text in entry["findings"])
    # The IKE secret of the test tunnel is in no output.
    assert vpn.IKE_SECRET not in out and vpn.IKE_SECRET not in json.dumps(report)


def test_check_mode_shows_the_change_and_makes_none(tunnel: Tunnel) -> None:
    """VPN-R9."""
    out = tunnel.play("--check")
    rows = recap(out)
    assert rows["sa"]["changed"] == 1 and rows["sb"]["changed"] == 1 and rows["sa"]["failed"] == 0
    assert "first as optional, then as required" in out
    for host in (tunnel.a, tunnel.b):
        assert host.exec("test", "-e", PPK_FILE, check=False).returncode != 0
        assert not tunnel.uses_ppk(host)


def test_apply_sets_the_ppk_on_both_ends_and_requires_it(tunnel: Tunnel) -> None:
    """VPN-R2 to VPN-R5: the key, its file, the proof `ppk=yes`, and no key in the output."""
    out = tunnel.play()
    rows = recap(out)
    assert rows["sa"]["failed"] == 0 and rows["sb"]["failed"] == 0
    secret = tunnel.secret(tunnel.a)
    # 32 bytes from the random source of the host, as hex. Both ends have the same one.
    assert re.fullmatch(r"[0-9a-f]{64}", secret) and tunnel.secret(tunnel.b) == secret
    assert len(set(secret)) > 8
    for host in (tunnel.a, tunnel.b):
        assert tunnel.uses_ppk(host)
        assert f"ppk: {tunnel.ppk_id(host)}, required" in vpn.sh(host, CONNS)
        assert vpn.sh(host, f"stat -c '%a %U' {PPK_FILE}").strip() == "600 root"
        timer = host.exec("systemctl", "is-active", "pqtk-vpn-revert-site.timer", check=False)
        assert timer.stdout.strip() == "inactive"
    assert vpn.ping(tunnel.a, tunnel.peer)
    assert int(vpn.sh(tunnel.a, "ip xfrm state | grep -c 'proto esp'")) >= 2
    assert "has ppk=yes (1 of 1)" in out
    # VPN-R4: the key is in no output, and the file on the controller is encrypted.
    assert secret not in out
    vault = tunnel.harness.ansible_shell(f"cat {VAULT}; stat -c %a {VAULT}").stdout
    assert vault.startswith("$ANSIBLE_VAULT;") and secret not in vault
    # The PPK stays after a restart of the service.
    vpn.sh(tunnel.b, "systemctl restart strongswan; sleep 2; swanctl --load-all >/dev/null 2>&1")
    vpn.sh(tunnel.a, "swanctl --terminate --ike site >/dev/null 2>&1;"
           " swanctl --initiate --child net >/dev/null 2>&1; true")  # fmt: skip
    tunnel.wait_ppk()


def test_assess_shows_the_proof_and_never_prints_the_key(tunnel: Tunnel) -> None:
    secret = tunnel.secret(tunnel.a)
    out = tunnel.harness.ansible_playbook("vpn-assess.yml", ["sa", "sb"]).stdout
    files = tunnel.harness.ansible_shell("cat pqtk-vpn-report.json pqtk-vpn-report.txt").stdout
    assert secret not in out and secret not in files
    report = json.loads(tunnel.harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
    for name in ("sa", "sb"):
        entry = report["hosts"][name]
        assert entry["ike_connections"][0]["ppk_required"] is True
        assert entry["ike_sas"][0]["ppk"] is True and entry["findings"] == []
    assert "yes (ppk=yes)" in files and "required" in files


def test_assess_names_a_child_whose_traffic_goes_in_clear_with_no_tunnel(tunnel: Tunnel) -> None:
    """VPN-R17: one end loses its trap policy. The report names that end, and the fact is
    real: with no tunnel, a ping passes there with no ESP state."""
    keep = "cp -p /etc/swanctl/conf.d/site.conf /root/site.conf.keep"
    vpn.sh(tunnel.b, f"{keep}; sed -i '/start_action/d' /etc/swanctl/conf.d/site.conf;"
           " swanctl --load-all >/dev/null 2>&1")  # fmt: skip
    try:
        tunnel.harness.ansible_playbook("vpn-assess.yml", ["sa", "sb"])
        report = json.loads(tunnel.harness.ansible_shell("cat pqtk-vpn-report.json").stdout)
        assert report["hosts"]["sa"]["ike_policies"] == [
            {"connection": "site", "child": "net", "mode": "TRANSPORT"}
        ]
        assert not any("goes in clear" in text for text in report["hosts"]["sa"]["findings"])
        assert report["hosts"]["sb"]["ike_policies"] == []
        assert any(
            "child net: no policy holds its traffic" in text
            for text in report["hosts"]["sb"]["findings"]
        )
        # The fact behind the finding, on the end with no policy.
        vpn.sh(tunnel.b, "swanctl --terminate --ike site >/dev/null 2>&1; true")
        vpn.sh(
            tunnel.a,
            "sed -i '/start_action/d' /etc/swanctl/conf.d/site.conf;"
            " swanctl --load-all >/dev/null 2>&1;"
            " swanctl --terminate --ike site >/dev/null 2>&1; true",
        )
        assert vpn.ping(tunnel.b, vpn.address(tunnel.a))
        assert vpn.sh(tunnel.b, "ip xfrm state | grep -c 'proto esp'; true").strip() == "0"
    finally:
        for host in (tunnel.a, tunnel.b):
            vpn.sh(host, "[ -f /root/site.conf.keep ] && cp -p /root/site.conf.keep"
                   " /etc/swanctl/conf.d/site.conf; rm -f /root/site.conf.keep;"
                   " swanctl --load-all >/dev/null 2>&1; true")  # fmt: skip
    vpn.sh(tunnel.a, "swanctl --initiate --child net >/dev/null 2>&1; true")
    tunnel.wait_ppk()


def test_a_second_run_reads_the_vault_file_and_changes_nothing(tunnel: Tunnel) -> None:
    secret = tunnel.secret(tunnel.a)
    rows = recap(tunnel.play())
    assert all(row["changed"] == 0 and row["failed"] == 0 for row in rows.values())
    assert tunnel.secret(tunnel.a) == secret


def test_a_peer_with_no_ppk_or_another_ppk_gets_no_tunnel(tunnel: Tunnel) -> None:
    """VPN-R6: the negative test, and the reason for `ppk_required`."""
    start = "swanctl --terminate --ike site >/dev/null 2>&1; swanctl --initiate --child net 2>&1"
    vpn.sh(
        tunnel.b,
        f"cp -p {PPK_FILE} /root/ppk.keep; rm {PPK_FILE}; swanctl --load-all >/dev/null 2>&1",
    )
    try:
        refused = tunnel.a.exec("sh", "-c", start, check=False)
        assert refused.returncode != 0
        assert "PPK required but peer does not support PPK" in refused.stdout
        assert "ESTABLISHED" not in vpn.sh(tunnel.a, SAS)
        # Another value with the same id.
        vpn.sh(tunnel.b, f"sed 's/secret = 0x..../secret = 0x0000/' /root/ppk.keep > {PPK_FILE};"
               f" chmod 600 {PPK_FILE}; swanctl --load-all >/dev/null 2>&1")  # fmt: skip
        wrong = tunnel.a.exec("sh", "-c", start, check=False)
        assert wrong.returncode != 0 and "AUTHENTICATION_FAILED" in wrong.stdout
    finally:
        vpn.sh(tunnel.b, f"cp -p /root/ppk.keep {PPK_FILE}; rm /root/ppk.keep;"
               " swanctl --load-all >/dev/null 2>&1")  # fmt: skip
    assert "completed successfully" in vpn.sh(tunnel.a, start)
    tunnel.wait_ppk()


def test_rotate_replaces_the_ppk_and_reports_the_interruption(tunnel: Tunnel) -> None:
    """VPN-R7: a ping each 0.2 seconds through the complete rotation."""
    old, old_id = tunnel.secret(tunnel.a), tunnel.ppk_id(tunnel.a)
    time.sleep(1)  # the id of a PPK holds the time in seconds
    tunnel.a.exec("sh", "-c", f"nohup ping -i 0.2 -c 100 -W 1 {tunnel.peer} > /tmp/pings 2>&1 &")
    out = tunnel.play("-e", "pqtk_vpn_action=rotate")
    assert recap(out)["sa"]["failed"] == 0
    new = tunnel.secret(tunnel.a)
    assert new != old and tunnel.secret(tunnel.b) == new and tunnel.ppk_id(tunnel.a) != old_id
    assert new not in out and old not in out
    assert tunnel.uses_ppk(tunnel.a) and tunnel.uses_ppk(tunnel.b)
    assert re.search(r"the last time took\s+\d+ ms", out)
    deadline = time.monotonic() + 60
    while "packets transmitted" not in vpn.sh(tunnel.a, "cat /tmp/pings"):
        assert time.monotonic() < deadline
        time.sleep(2)
    summary = re.search(
        r"(\d+) packets transmitted, (\d+) received", vpn.sh(tunnel.a, "cat /tmp/pings")
    )
    assert summary
    # The connection starts again two times. A few probes can fall into those moments.
    assert int(summary.group(1)) - int(summary.group(2)) <= 5, summary.group(0)
    assert tunnel.harness.ansible_shell(f"head -c 14 {VAULT}.previous").stdout == "$ANSIBLE_VAULT"


def test_no_proof_in_time_puts_the_old_ppk_back_on_each_end(tunnel: Tunnel) -> None:
    """VPN-R8: the playbook stops after the change, as a lost controller does."""
    old = tunnel.secret(tunnel.a)
    time.sleep(1)
    out = tunnel.play("-e", "pqtk_vpn_action=rotate", "--skip-tags", "pqtk_vpn_confirm",
                      "-e", "pqtk_vpn_confirm_seconds=5")  # fmt: skip
    assert recap(out)["sa"]["failed"] == 0
    assert tunnel.secret(tunnel.a) != old
    deadline = time.monotonic() + 120
    while tunnel.secret(tunnel.a) != old or tunnel.secret(tunnel.b) != old:
        assert time.monotonic() < deadline, "the timer did not restore the PPK"
        time.sleep(3)
    tunnel.wait_ppk(timeout=120)
    vpn.wait_ping(tunnel.a, tunnel.peer)
    rows = recap(tunnel.play())
    assert all(row["changed"] == 0 for row in rows.values())
