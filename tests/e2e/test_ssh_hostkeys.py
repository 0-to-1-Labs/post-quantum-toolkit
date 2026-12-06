"""Spec 07, Part 3: the host key role (SSH-R7, SSH-R16, SSH-R21) on OpenSSH 10.6.

The tests run in the order of the file: before, the step `add`, a removal that is
too early, and the step `remove`. The 10.6 client is the host `forky` itself; the
controller has OpenSSH 10.0, which does not know the PQ key type.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness
from tests.e2e.test_ssh_harden import content, no_leftover, recap

PQ = "ssh-mldsa44-ed25519"
# Fedora 45 has Python 3.15; ansible-core 2.19 of the controller needs an older one.
INVENTORY = {
    "fedora45": "fedora45 ansible_python_interpreter=/usr/bin/python3.13",
    "forky": "forky",
    "debian13": "debian13",
}
NEW = ("fedora45", "forky")
DROPIN = "/etc/ssh/sshd_config.d/10-pqtk-hostkey.conf"
PQ_KEY = "/etc/ssh/ssh_host_mldsa44_ed25519_key"
RSA_KEY = "/etc/ssh/ssh_host_pqtk_rsa3072_key"
SSH = "ssh -o BatchMode=yes -o ConnectTimeout=5"


class Fleet:
    def __init__(self, harness: Harness, hosts: dict[str, Container]) -> None:
        self.harness = harness
        self.hosts = hosts
        self.client = hosts["forky"]

    def play(self, *args: str, check: bool = True) -> str:
        return self.harness.ansible_playbook(
            "ssh-hostkeys.yml", list(INVENTORY.values()), *args, check=check
        ).stdout

    def host_keys(self, name: str) -> list[str]:
        out = self.hosts[name].exec("sh", "-c", "sshd -T 2>/dev/null | grep -i '^hostkey '").stdout
        return [line.split()[1] for line in out.splitlines()]

    def probe(self, name: str) -> dict[str, object]:
        run = self.harness.ansible_shell(f"pqtk-probe ssh --json {name}:22", check=False)
        result: dict[str, object] = json.loads(run.stdout)
        return result

    def client_ssh(self, name: str, options: str, user: str = "admin") -> str:
        """A login from the 10.6 client. Return the debug output and the exit code."""
        run = self.client.exec(
            "sh", "-c", f"{SSH} -v {options} {user}@{name} true 2>&1; echo exit=$?", check=False
        )
        return run.stdout

    def known_types(self, name: str) -> list[str]:
        out = self.client.exec("sh", "-c", f"ssh-keygen -F {name} | grep -v '^#'").stdout
        return sorted(line.split()[1] for line in out.splitlines())


@pytest.fixture(scope="module")
def fleet(
    harness: Harness, ansible_image: str, ssh_host_image: Callable[[str], str]
) -> Iterator[Fleet]:
    hosts = {name: harness.start_ssh_host(ssh_host_image(name), name) for name in INVENTORY}
    fleet = Fleet(harness, hosts)
    # A client with a key of its own, which knows the hosts from before the change.
    public = fleet.client.exec(
        "sh", "-c", "ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519"
        " && cat /root/.ssh/id_ed25519.pub"
    ).stdout  # fmt: skip
    for name in NEW:
        hosts[name].exec("sh", "-c", f"echo '{public.strip()}' >> /home/admin/.ssh/authorized_keys")
        first = fleet.client_ssh(name, "-o StrictHostKeyChecking=accept-new")
        assert "exit=0" in first, first
    fleet.client.exec("cp", "/root/.ssh/known_hosts", "/root/known_hosts.away")
    yield fleet


def test_before_the_role_each_client_uses_a_classical_host_key(fleet: Fleet) -> None:
    assert fleet.probe("fedora45")["host_key_pq_offered"] is False
    for name in NEW:
        assert fleet.known_types(name) == ["ssh-ed25519"]
        assert "kex: host key algorithm: ssh-ed25519" in fleet.client_ssh(name, "")


def test_check_mode_shows_the_change_and_makes_none(fleet: Fleet) -> None:
    before = {name: content(host) for name, host in fleet.hosts.items()}
    rows = recap(fleet.play("--check"))
    for name, host in fleet.hosts.items():
        assert rows[name]["failed"] == 0
        assert rows[name]["changed"] == (1 if name in NEW else 0), name
        assert content(host) == before[name], name


def test_the_step_add_serves_the_pq_key_and_keeps_the_old_keys(fleet: Fleet) -> None:
    """SSH-R7, SSH-R16, SSH-R21."""
    old_keys = {name: fleet.host_keys(name) for name in NEW}
    main = {n: fleet.hosts[n].exec("sha256sum", "/etc/ssh/sshd_config").stdout for n in NEW}
    policy = (
        fleet.hosts["fedora45"]
        .exec(
            "sh", "-c", "update-crypto-policies --show; sha256sum /etc/crypto-policies/back-ends/*"
        )
        .stdout
    )
    output = fleet.play()
    rows = recap(output)
    # A host with no PQ key type gets the reason, and no change (user decision, 2026-12-06).
    assert rows["debian13"]["changed"] == 0 and rows["debian13"]["failed"] == 0
    assert "OpenSSH 10.0 has no PQ host key type" in output
    assert "ssh_host_pqtk" not in fleet.hosts["debian13"].exec("ls", "/etc/ssh").stdout
    for name in NEW:
        host = fleet.hosts[name]
        assert rows[name]["failed"] == 0 and rows[name]["changed"] > 0, name
        kept = [key for key in old_keys[name] if key != PQ_KEY]
        assert fleet.host_keys(name) == [PQ_KEY, RSA_KEY, *kept], name
        assert host.exec("sha256sum", "/etc/ssh/sshd_config").stdout == main[name]
        modes = host.exec("stat", "-c", "%a %U", PQ_KEY, RSA_KEY, DROPIN).stdout.split("\n")
        assert modes[:3] == ["600 root", "600 root", "600 root"], name
        rsa = host.exec("ssh-keygen", "-l", "-f", RSA_KEY + ".pub").stdout
        assert rsa.startswith("3072 ") and rsa.strip().endswith("(RSA)")
        # The server offers the PQ type, and a 10.6 client that asks for it gets it.
        assert fleet.probe(name)["host_key_pq_offered"] is True, name
        asked = fleet.client_ssh(
            name, f"-o HostKeyAlgorithms={PQ} -o UserKnownHostsFile=/dev/null"
            " -o StrictHostKeyChecking=no"
        )  # fmt: skip
        assert f"kex: host key algorithm: {PQ}" in asked and "exit=0" in asked, name
        # The controller has OpenSSH 10.0 and no PQ type: it still connects.
        assert fleet.harness.ssh_login(name).returncode == 0, name
        # A client that knew the host learns the new keys at its next login (UpdateHostKeys).
        learned = fleet.client_ssh(name, "-o StrictHostKeyChecking=yes")
        assert "exit=0" in learned, learned
        # The RSA 3072 key is new on each host. Debian forky made its PQ key at install,
        # so a client can know that key from an earlier login.
        assert "Learned new hostkey: RSA" in learned, name
        types = fleet.known_types(name)
        assert PQ in types and "ssh-rsa" in types and "ssh-ed25519" in types, name
        no_leftover(host)
    # The crypto policy of the Red Hat family host is as before: the role wrote a drop-in file.
    assert (
        policy
        == fleet.hosts["fedora45"]
        .exec(
            "sh", "-c", "update-crypto-policies --show; sha256sum /etc/crypto-policies/back-ends/*"
        )
        .stdout
    )
    # No private key came to the controller.
    assert "ssh_host" not in fleet.harness.ansible_shell("ls -R /work").stdout
    # A second run changes nothing.
    again = recap(fleet.play())
    for name in INVENTORY:
        assert again[name]["changed"] == 0 and again[name]["failed"] == 0, name


def test_the_option_lets_a_pq_user_key_log_in_where_the_policy_refuses_it(fleet: Fleet) -> None:
    """SSH-R30: Fedora 45 refuses a PQ user key by its crypto policy; Debian forky accepts
    it. With the option, the same drop-in file adds the type on both."""
    fleet.client.exec("sh", "-c", "ssh-keygen -q -t mldsa44-ed25519 -N '' -f /root/.ssh/id_pq")
    public = fleet.client.exec("cat", "/root/.ssh/id_pq.pub").stdout.strip()
    for name in NEW:
        fleet.hosts[name].exec("sh", "-c", f"echo '{public}' >> /home/admin/.ssh/authorized_keys")
    login = "-i /root/.ssh/id_pq -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes"
    assert "exit=0" in fleet.client_ssh("forky", login)
    refused = fleet.client_ssh("fedora45", login)
    assert "exit=255" in refused and "Permission denied" in refused, refused
    # The assess report names the host that refuses.
    fleet.harness.ansible_playbook("ssh-assess.yml", list(INVENTORY.values()))
    report = json.loads(fleet.harness.ansible_shell("cat pqtk-ssh-report.json").stdout)
    assert report["hosts"]["fedora45"]["pq_user_keys_accepted"] is False
    assert report["hosts"]["forky"]["pq_user_keys_accepted"] is True
    assert any(
        "refuses a login with a PQ user key" in text
        for text in report["hosts"]["fedora45"]["findings"]
    )
    rows = recap(fleet.play("-e", "pqtk_ssh_accept_pq_user_keys=true"))
    for name in NEW:
        assert rows[name]["failed"] == 0, name
        accepted = (
            fleet.hosts[name]
            .exec("sh", "-c", "sshd -T 2>/dev/null | grep -i '^pubkeyacceptedalgorithms '")
            .stdout.split()[1]
        )
        assert accepted.startswith(f"{PQ},"), name
        used = fleet.client_ssh(name, login)
        assert "exit=0" in used and "MLDSA44-ED25519" in used, used
        # The key of the first test still logs in.
        assert "exit=0" in fleet.client_ssh(name, "-o StrictHostKeyChecking=yes")
        no_leftover(fleet.hosts[name])
    again = recap(fleet.play("-e", "pqtk_ssh_accept_pq_user_keys=true"))
    assert all(row["changed"] == 0 for row in again.values())


def test_the_assess_report_gives_the_pq_key_the_class_hybrid(fleet: Fleet) -> None:
    """SSH-R15."""
    fleet.harness.ansible_playbook("ssh-assess.yml", list(INVENTORY.values()))
    report = json.loads(fleet.harness.ansible_shell("cat pqtk-ssh-report.json").stdout)
    for name in NEW:
        entry = report["hosts"][name]
        classes = {key["file"]: (key["type"], key["class"]) for key in entry["host_keys"]}
        assert classes[PQ_KEY + ".pub"] == ("MLDSA44-ED25519", "hybrid")
        assert classes[RSA_KEY + ".pub"] == ("RSA", "classical")
        assert not any("Each host key is classical" in text for text in entry["findings"])
        assert entry["probe"]["host_key_pq_offered"] is True
    assert any(
        "has no PQ host key type" in text for text in report["hosts"]["debian13"]["findings"]
    )


def test_a_removal_before_the_end_of_the_window_stops(fleet: Fleet) -> None:
    before = {name: content(fleet.hosts[name]) for name in NEW}
    output = fleet.play("-e", "pqtk_hostkey_step=remove", check=False)
    rows = recap(output)
    assert "The step add ran 0 day(s) ago, and the window is 30 days." in output
    for name in NEW:
        assert rows[name]["failed"] == 1, name
        assert content(fleet.hosts[name]) == before[name], name
        assert len(fleet.host_keys(name)) > 2, name


def test_the_step_remove_keeps_a_client_that_logged_in_and_breaks_one_that_was_away(
    fleet: Fleet,
) -> None:
    old_keys = {name: fleet.host_keys(name)[2:] for name in NEW}
    rows = recap(fleet.play("-e", "pqtk_hostkey_step=remove", "-e", "pqtk_hostkey_force=true"))
    for name in NEW:
        host = fleet.hosts[name]
        assert rows[name]["failed"] == 0 and rows[name]["changed"] > 0, name
        assert fleet.host_keys(name) == [PQ_KEY, RSA_KEY], name
        left = host.exec("sh", "-c", "ls /etc/ssh/ssh_host_*").stdout.split()
        assert sorted(left) == sorted([PQ_KEY, PQ_KEY + ".pub", RSA_KEY, RSA_KEY + ".pub"]), name
        assert old_keys[name], name
        # The client that logged in during the window: no warning, and the old entries go.
        stays = fleet.client_ssh(name, "-o StrictHostKeyChecking=yes")
        assert "exit=0" in stays, stays
        assert "Deprecating obsolete hostkey" in stays, name
        assert fleet.known_types(name) == sorted([PQ, "ssh-rsa"]), name
        # The client that was away knows the old Ed25519 key only: it refuses the host.
        away = fleet.client_ssh(
            name, "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/root/known_hosts.away"
        )
        assert "exit=255" in away, away
        assert re.search(r"Host key verification failed|IDENTIFICATION HAS CHANGED", away), away
        # The classical key is the RSA 3072 key; a client with no PQ type uses it.
        assert fleet.harness.ssh_login(name).returncode == 0, name
        assert fleet.probe(name)["host_key_algorithms"] == [PQ, "rsa-sha2-512", "rsa-sha2-256"]
        no_leftover(host)
