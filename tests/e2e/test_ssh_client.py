"""Spec 07, Part 4: the client config role (SSH-R9, SSH-R17) and `pqtk-config ssh-client`.

Each proof is a real key exchange from the SSH client of a host to another host.
The server `al2` (OpenSSH 7.4) has classical key exchange only.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness
from tests.e2e.test_ssh_harden import HYBRID, content, recap

INVENTORY = {
    "ubuntu22": "ubuntu22",
    "debian13": "debian13",
    "rocky9": "rocky9",
    "alma10": "alma10",
    "forky": "forky",
    "fedora45": "fedora45 ansible_python_interpreter=/usr/bin/python3.13",
    "al2": "al2",
}
CLIENTS = [name for name in INVENTORY if name != "al2"]
POLICY = ("rocky9", "alma10", "fedora45")
DROPIN = "/etc/ssh/ssh_config.d/10-pqtk.conf"
PQ = "ssh-mldsa44-ed25519"
SSH = (
    "ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    " -o ConnectTimeout=5 nobody@{} true 2>&1"
)


class Fleet:
    def __init__(self, harness: Harness, hosts: dict[str, Container]) -> None:
        self.harness = harness
        self.hosts = hosts
        # The address, not the name: the resolver of a Fedora container does not know
        # the names of the Docker network (tested 2026-12-06).
        self.address = {
            name: host.inspect("{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}").strip()
            for name, host in hosts.items()
        }
        self.original = {name: content(host) for name, host in hosts.items()}

    def play(self, *args: str, check: bool = True) -> str:
        return self.harness.ansible_playbook(
            "ssh-client.yml", list(INVENTORY.values()), *args, check=check
        ).stdout

    def exchange(self, client: str, server: str) -> str:
        """Start a key exchange from the SSH client of one host to another host."""
        command = SSH.format(self.address[server])
        return self.hosts[client].exec("su", "admin", "-c", command, check=False).stdout

    def client_kex(self, name: str) -> list[str]:
        out = (
            self.hosts[name]
            .exec("sh", "-c", "ssh -G x 2>/dev/null | sed -n 's/^kexalgorithms //p'")
            .stdout
        )
        return out.strip().split(",")

    def server_state(self, name: str) -> str:
        return self.hosts[name].exec(
            "sh", "-c",
            "sshd -T 2>/dev/null | grep -i '^kexalgorithms';"
            " systemctl show -p ActiveEnterTimestamp sshd ssh 2>/dev/null",
        ).stdout  # fmt: skip

    def reset(self) -> None:
        for name, host in self.hosts.items():
            host.exec(
                "sh", "-c",
                f"rm -f {DROPIN} /etc/crypto-policies/policies/modules/PQTK-SSH-CLIENT.pmod;"
                " if command -v update-crypto-policies >/dev/null; then"
                " update-crypto-policies --no-reload --set DEFAULT >/dev/null 2>&1; fi; true",
            )  # fmt: skip
            assert content(host) == self.original[name], name


@pytest.fixture(scope="module")
def fleet(
    harness: Harness, ansible_image: str, ssh_host_image: Callable[[str], str]
) -> Iterator[Fleet]:
    hosts = {name: harness.start_ssh_host(ssh_host_image(name), name) for name in INVENTORY}
    yield Fleet(harness, hosts)


def negotiated(log: str) -> str | None:
    found = re.search(r"kex: algorithm: (\S+)", log)
    return found.group(1) if found else None


def test_check_mode_shows_the_change_and_makes_none(fleet: Fleet) -> None:
    rows = recap(fleet.play("--check"))
    for name, host in fleet.hosts.items():
        assert rows[name]["failed"] == 0
        assert rows[name]["changed"] == (1 if name in CLIENTS else 0), name
        assert content(host) == fleet.original[name], name


def test_pq_required_gives_a_client_that_refuses_a_classical_server(fleet: Fleet) -> None:
    fleet.reset()
    servers_before = {name: fleet.server_state(name) for name in CLIENTS}
    output = fleet.play()
    rows = recap(output)
    assert "has no hybrid key exchange algorithm. The client role changes nothing" in output
    assert rows["al2"]["changed"] == 0 and content(fleet.hosts["al2"]) == fleet.original["al2"]
    for name in CLIENTS:
        assert rows[name]["failed"] == 0 and rows[name]["changed"] > 0, name
        kex = fleet.client_kex(name)
        assert kex and set(kex) <= HYBRID, name
        # sshd of the host has its list from before, and it did not restart.
        assert fleet.server_state(name) == servers_before[name], name
        # A real exchange with a server that has each hybrid algorithm, and with one that has none.
        assert negotiated(fleet.exchange(name, "debian13")) in HYBRID, name
        refused = fleet.exchange(name, "al2")
        assert "no matching key exchange method found" in refused, name
        has_file = fleet.hosts[name].exec("test", "-f", DROPIN, check=False).returncode == 0
        if name in POLICY:
            policy = fleet.hosts[name].exec("update-crypto-policies", "--show").stdout.strip()
            assert policy == "DEFAULT:PQTK-SSH-CLIENT", name
            # The file holds the host key setting only, and only where the client knows the type.
            assert has_file is (name == "fedora45"), name
        else:
            assert has_file, name
    again = recap(fleet.play())
    for name in INVENTORY:
        assert again[name]["changed"] == 0 and again[name]["failed"] == 0, name


def test_a_10_6_client_uses_the_pq_host_key_first(fleet: Fleet) -> None:
    """SSH-R16: the client fragment has the PQ type first. The server `forky` has a PQ key."""
    fleet.reset()
    before = fleet.exchange("forky", "forky")
    assert "kex: host key algorithm: ssh-ed25519" in before
    fleet.play()
    after = fleet.exchange("forky", "forky")
    assert f"kex: host key algorithm: {PQ}" in after
    # An older client has no such type; its fragment has no host key line.
    assert "HostKeyAlgorithms" not in fleet.hosts["debian13"].exec("cat", DROPIN).stdout


def test_compat_keeps_the_classical_algorithms_after_the_hybrid_ones(fleet: Fleet) -> None:
    fleet.reset()
    rows = recap(fleet.play("-e", "pqtk_profile=compat"))
    for name in CLIENTS:
        assert rows[name]["failed"] == 0, name
        kex = fleet.client_kex(name)
        assert kex[0] in HYBRID and any(n not in HYBRID for n in kex), name
        assert negotiated(fleet.exchange(name, "debian13")) in HYBRID, name
        classical = fleet.exchange(name, "al2")
        assert negotiated(classical) not in HYBRID and negotiated(classical), name


def test_the_server_role_and_the_client_role_work_on_one_host(fleet: Fleet) -> None:
    """Two policy modules on one Red Hat family host; a drop-in file each on Debian."""
    fleet.reset()
    pair = [INVENTORY["rocky9"], INVENTORY["debian13"]]
    fleet.harness.ansible_playbook("ssh-harden.yml", pair)
    fleet.harness.ansible_playbook("ssh-client.yml", pair)
    rocky = fleet.hosts["rocky9"]
    assert rocky.exec("update-crypto-policies", "--show").stdout.strip() == (
        "DEFAULT:PQTK-SSH:PQTK-SSH-CLIENT"
    )
    for name in ("rocky9", "debian13"):
        assert set(fleet.client_kex(name)) <= HYBRID
        server = (
            fleet.hosts[name]
            .exec("sh", "-c", "sshd -T 2>/dev/null | sed -n 's/^kexalgorithms //p'")
            .stdout.strip()
            .split(",")
        )
        assert set(server) <= HYBRID, name
    # A second run of each role changes nothing: one module does not hide the other.
    for playbook in ("ssh-harden.yml", "ssh-client.yml"):
        rows = recap(fleet.harness.ansible_playbook(playbook, pair).stdout)
        assert all(row["changed"] == 0 and row["failed"] == 0 for row in rows.values()), playbook
    assert negotiated(fleet.exchange("rocky9", "debian13")) in HYBRID
