"""Spec 07, Part 2: the key exchange role with lockout protection.

SSH-R2 to SSH-R6, SSH-R10, SSH-R12, SSH-R17, SSH-R18, SSH-R20. The hosts are systemd
containers with the OpenSSH package of each distribution. Each proof is a real key
exchange: the probe from the controller, and `ssh` with a fixed algorithm list.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker

# name -> (method, the list under pq-required)
SUPPORTED = {
    "ubuntu22": ("dropin", ["sntrup761x25519-sha512@openssh.com"]),
    "ubuntu24": ("dropin", ["sntrup761x25519-sha512@openssh.com"]),
    "debian13": ("dropin", ["mlkem768x25519-sha256", "sntrup761x25519-sha512",
                            "sntrup761x25519-sha512@openssh.com"]),
    "rocky9": ("policy", ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"]),
    "al2023": ("policy", ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"]),
    "alma10": ("policy", ["mlkem768x25519-sha256"]),
}  # fmt: skip
TOO_OLD = "al2"
ALL = [*SUPPORTED, TOO_OLD]
HYBRID = {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
CLASSICAL_ONLY = "KexAlgorithms=curve25519-sha256"
DROPIN = "/etc/ssh/sshd_config.d/10-pqtk-kex.conf"
MODULE = "/etc/crypto-policies/policies/modules/PQTK-SSH.pmod"
REVERT = "/var/lib/pqtk-ssh/revert.sh"
TEST_PORT = 22022

# The content of each file that the role could change. No private key is read.
# `CURRENT.pol` is a state file of the policy tool: release 10 writes it at the first
# `--set`, and it stays after the revert (tested 2026-12-05, AlmaLinux 10).
CONTENT = (
    "{ find /etc/ssh /etc/crypto-policies -type f ! -name '*_key' ! -name CURRENT.pol"
    " -exec sha256sum {} + ;"
    " find /etc/ssh /etc/crypto-policies -type l -exec ls -l {} + | awk '{print $9,$10,$11}' ;"
    " update-crypto-policies --show 2>/dev/null ; } 2>/dev/null | sort"
)


def content(host: Container) -> str:
    return host.exec("sh", "-c", CONTENT).stdout


def effective_kex(host: Container) -> list[str]:
    out = host.exec("sh", "-c", "sshd -T 2>/dev/null | sed -n 's/^kexalgorithms //p'").stdout
    return out.strip().split(",")


def recap(output: str) -> dict[str, dict[str, int]]:
    """The numbers of the `PLAY RECAP` of one playbook run, per host."""
    rows: dict[str, dict[str, int]] = {}
    for line in output.split("PLAY RECAP", 1)[1].splitlines():
        name, _, rest = line.partition(":")
        if rest:
            rows[name.strip()] = {
                key: int(value) for key, value in re.findall(r"(\w+)=(\d+)", rest)
            }
    return rows


def no_leftover(host: Container) -> None:
    """SSH-R20: no timer and no second sshd stay after a run."""
    state = host.exec(
        "sh", "-c",
        "systemctl is-active pqtk-ssh-revert.timer; ls /run/pqtk-sshd-test.pid 2>&1;"
        f" ss -ltn 2>/dev/null | grep -c ':{TEST_PORT} ' ; true",
        check=False,
    ).stdout  # fmt: skip
    assert state.splitlines()[0] == "inactive", state
    assert "No such file" in state, state
    assert state.strip().splitlines()[-1] == "0", state


class Fleet:
    def __init__(self, harness: Harness, hosts: dict[str, Container]) -> None:
        self.harness = harness
        self.hosts = hosts
        self.original = {name: content(host) for name, host in hosts.items()}
        self.original_kex = {name: effective_kex(host) for name, host in hosts.items()}

    def baseline(self) -> None:
        """Put each host back to the state from before the first run, with the revert script."""
        for name, host in self.hosts.items():
            host.exec("sh", "-c", f"if [ -f {REVERT} ]; then sh {REVERT}; fi")
            assert content(host) == self.original[name], f"{name}: the revert script left a change"

    def harden(self, *args: str, check: bool = True) -> str:
        return self.harness.ansible_playbook("ssh-harden.yml", ALL, *args, check=check).stdout

    def connects(self, name: str, *options: str) -> bool:
        return self.harness.ssh_login(name, "true", *options).returncode == 0

    def probe_class(self, name: str) -> str:
        run = self.harness.ansible_shell(f"pqtk-probe ssh --json {name}:22", check=False)
        result: str = json.loads(run.stdout)["predicted_kex_class"]
        return result


@pytest.fixture(scope="module")
def fleet(
    harness: Harness, ansible_image: str, ssh_host_image: Callable[[str], str]
) -> Iterator[Fleet]:
    hosts = {name: harness.start_ssh_host(ssh_host_image(name), name) for name in ALL}
    yield Fleet(harness, hosts)


def test_check_mode_shows_the_change_and_makes_none(fleet: Fleet) -> None:
    """SSH-R12."""
    fleet.baseline()
    rows = recap(fleet.harden("--check"))
    for name, host in fleet.hosts.items():
        assert rows[name]["failed"] == 0
        assert rows[name]["changed"] == (1 if name in SUPPORTED else 0), name
        assert content(host) == fleet.original[name], name
        assert not host.exec("sh", "-c", f"test -e {REVERT}", check=False).returncode == 0
        if name in SUPPORTED:
            no_leftover(host)


def test_pq_required_is_the_default_and_gives_a_hybrid_list_only(fleet: Fleet) -> None:
    """SSH-R2, SSH-R3, SSH-R6, SSH-R17, SSH-R18, SSH-R20: one run, then the facts of each host."""
    fleet.baseline()
    main_before = {
        name: host.exec("sha256sum", "/etc/ssh/sshd_config").stdout
        for name, host in fleet.hosts.items()
    }
    client_before = {
        name: host.exec("sh", "-c", "ssh -G x 2>/dev/null | grep -i ^kexalgorithms").stdout
        for name, host in fleet.hosts.items()
    }
    tls_before = {
        name: fleet.hosts[name]
        .exec("sh", "-c", "cat /etc/crypto-policies/back-ends/opensslcnf.config")
        .stdout
        for name, (method, _) in SUPPORTED.items()
        if method == "policy"
    }
    output = fleet.harden()
    rows = recap(output)
    for name, (method, expected) in SUPPORTED.items():
        host = fleet.hosts[name]
        assert rows[name]["failed"] == 0 and rows[name]["changed"] > 0, name
        # The effective list: the expected one, hybrid only, and known to the binary.
        kex = effective_kex(host)
        assert kex == expected, name
        assert set(kex) <= HYBRID
        known = host.exec("ssh", "-Q", "kex").stdout.split()
        assert set(kex) <= set(known), name
        # The main file is as before. One place holds the change.
        assert host.exec("sha256sum", "/etc/ssh/sshd_config").stdout == main_before[name]
        has_dropin = host.exec("test", "-f", DROPIN, check=False).returncode == 0
        has_module = host.exec("test", "-f", MODULE, check=False).returncode == 0
        assert (has_dropin, has_module) == ((method == "dropin"), (method == "policy")), name
        if method == "policy":
            policy = host.exec("update-crypto-policies", "--show").stdout.strip()
            assert policy == "DEFAULT:PQTK-SSH"
            # SSH-R18: the SSH client of the host and the TLS back end are as before.
            now = host.exec("sh", "-c", "ssh -G x 2>/dev/null | grep -i ^kexalgorithms").stdout
            assert now == client_before[name], name
            tls = host.exec("sh", "-c", "cat /etc/crypto-policies/back-ends/opensslcnf.config")
            assert tls.stdout == tls_before[name], name
        # The proof from outside: the probe, a real key exchange, and a classical client.
        assert fleet.probe_class(name) == "hybrid", name
        login = fleet.harness.ssh_login(name, "true", "LogLevel=DEBUG1")
        assert login.returncode == 0, login.stdout
        negotiated = re.search(r"kex: algorithm: (\S+)", login.stdout)
        assert negotiated and negotiated.group(1) in HYBRID, name
        refused = fleet.harness.ssh_login(name, "true", CLASSICAL_ONLY)
        assert refused.returncode != 0, name
        assert "no matching key exchange method found" in refused.stdout, name
        no_leftover(host)
    # A limit of release 10: its list has no sntrup761, so a client with sntrup761 only
    # (Ubuntu 24.04, OpenSSH 9.6) finds no common algorithm. The same client finds one
    # with the release 9 server: the exchange passes, and only the login is refused.
    client = fleet.hosts["ubuntu24"]
    probe_login = "ssh -o BatchMode=yes -o StrictHostKeyChecking=no nobody@{} true 2>&1"
    to_10 = client.exec("sh", "-c", probe_login.format("alma10"), check=False).stdout
    assert "no matching key exchange method found" in to_10
    to_9 = client.exec("sh", "-c", probe_login.format("rocky9"), check=False).stdout
    assert "no matching key exchange" not in to_9 and "Permission denied" in to_9
    # A second run changes nothing.
    again = recap(fleet.harden())
    for name in ALL:
        assert again[name]["changed"] == 0 and again[name]["failed"] == 0, name


def test_a_host_below_the_floor_gets_a_reason_and_no_change(fleet: Fleet) -> None:
    """SSH-R10: Amazon Linux 2 has OpenSSH 7.4."""
    fleet.baseline()
    output = fleet.harden()
    rows = recap(output)
    assert rows[TOO_OLD]["changed"] == 0 and rows[TOO_OLD]["failed"] == 0
    assert "OpenSSH 7.4 is older than 8.9. The hardening role changes nothing on this host." in (
        output
    )
    assert content(fleet.hosts[TOO_OLD]) == fleet.original[TOO_OLD]
    assert effective_kex(fleet.hosts[TOO_OLD]) == fleet.original_kex[TOO_OLD]


def test_compat_puts_the_hybrid_algorithms_first_and_keeps_the_classical_list(
    fleet: Fleet,
) -> None:
    fleet.baseline()
    rows = recap(fleet.harden("-e", "pqtk_profile=compat"))
    for name, (_, hybrid_list) in SUPPORTED.items():
        host = fleet.hosts[name]
        assert rows[name]["failed"] == 0, name
        kex = effective_kex(host)
        assert kex[: len(hybrid_list)] == hybrid_list, name
        was_classical = [n for n in fleet.original_kex[name] if n not in HYBRID]
        assert [n for n in kex if n not in HYBRID] == was_classical, name
        assert was_classical, name
        assert fleet.probe_class(name) == "hybrid", name
        # An old client still connects. Its session has no protection; the docs say so.
        assert fleet.connects(name, CLASSICAL_ONLY), name
        no_leftover(host)


def test_a_controller_that_cannot_use_the_new_list_changes_nothing(fleet: Fleet) -> None:
    """SSH-R4: the login on the test port fails, so the main sshd never gets the config."""
    fleet.baseline()
    output = fleet.harden(
        "-e", f"ansible_ssh_common_args='-o {CLASSICAL_ONLY}'", check=False
    )  # fmt: skip
    rows = recap(output)
    assert "Log in to the second sshd from the controller" in output
    assert "The state from before the run is back." in output
    for name in SUPPORTED:
        host = fleet.hosts[name]
        assert rows[name]["failed"] == 1 and rows[name]["rescued"] == 1, name
        assert content(host) == fleet.original[name], name
        assert effective_kex(host) == fleet.original_kex[name], name
        assert fleet.connects(name, CLASSICAL_ONLY), name
        no_leftover(host)


def test_a_controller_that_checks_host_keys_can_run_the_role(fleet: Fleet) -> None:
    """The login on the test port uses the known_hosts entry of the main port (HostKeyAlias)."""
    fleet.baseline()
    names = " ".join(SUPPORTED)
    fleet.harness.ansible_shell(f"ssh-keyscan {names} > /work/known_hosts 2>/dev/null")
    strict = "-o UserKnownHostsFile=/work/known_hosts -o StrictHostKeyChecking=yes"
    output = fleet.harden(
        "-e", "ansible_host_key_checking=true", "-e", f"ansible_ssh_common_args='{strict}'",
        check=False,
    )  # fmt: skip
    rows = recap(output)
    for name, (_, expected) in SUPPORTED.items():
        assert rows[name]["failed"] == 0 and rows[name]["unreachable"] == 0, output[-3000:]
        assert effective_kex(fleet.hosts[name]) == expected, name


def test_the_timer_restores_the_old_state_when_no_login_confirms(fleet: Fleet) -> None:
    """SSH-R5, SSH-R20: the playbook stops after the reload, as a lost controller does.

    The steps after the reload have the tag `pqtk_ssh_confirm`; the test leaves them out.
    """
    fleet.baseline()
    seconds = 25
    started = time.monotonic()
    rows = recap(
        fleet.harden("--skip-tags", "pqtk_ssh_confirm", "-e", f"pqtk_ssh_revert_seconds={seconds}")
    )
    for name, (_, expected) in SUPPORTED.items():
        host = fleet.hosts[name]
        assert rows[name]["failed"] == 0, name
        if time.monotonic() - started < seconds - 5:
            # The new config is live, and the timer waits.
            assert effective_kex(host) == expected, name
            timer = host.exec("systemctl", "is-active", "pqtk-ssh-revert.timer", check=False)
            assert timer.stdout.strip() == "active", name
    deadline = started + seconds + 60
    pending = set(SUPPORTED)
    while pending and time.monotonic() < deadline:
        pending = {n for n in pending if content(fleet.hosts[n]) != fleet.original[n]}
        time.sleep(1)
    assert not pending, f"no revert on {sorted(pending)}"
    for name in SUPPORTED:
        host = fleet.hosts[name]
        assert effective_kex(host) == fleet.original_kex[name], name
        # The main sshd has the old list again: a classical client connects.
        deadline = time.monotonic() + 15
        while not fleet.connects(name, CLASSICAL_ONLY):
            assert time.monotonic() < deadline, f"{name}: the main sshd did not take the old list"
            time.sleep(1)
        no_leftover(host)


def test_the_revert_survives_a_restart_of_the_host(fleet: Fleet) -> None:
    """SSH-R29: the host restarts in the window, with the new config on its disk. The timer
    is on disk also, so the old state comes back after the restart. One host per method."""
    fleet.baseline()
    seconds = 45
    fleet.harden("--skip-tags", "pqtk_ssh_confirm", "-e", f"pqtk_ssh_revert_seconds={seconds}")
    restarted = ("debian13", "rocky9")
    for name in restarted:
        assert content(fleet.hosts[name]) != fleet.original[name], name
        docker("restart", fleet.hosts[name].name, timeout=120)
    deadline = time.monotonic() + seconds + 120
    pending = set(SUPPORTED)
    while pending and time.monotonic() < deadline:
        done = set()
        for name in pending:
            state = fleet.hosts[name].exec("sh", "-c", CONTENT, check=False)
            if state.returncode == 0 and state.stdout == fleet.original[name]:
                done.add(name)
        pending -= done
        time.sleep(2)
    assert not pending, f"no revert on {sorted(pending)}"
    for name in restarted:
        host = fleet.hosts[name]
        assert effective_kex(host) == fleet.original_kex[name], name
        deadline = time.monotonic() + 30
        while not fleet.connects(name, CLASSICAL_ONLY):
            assert time.monotonic() < deadline, f"{name}: sshd did not take the old list"
            time.sleep(1)
        # The unit files of the timer are gone: it cannot run again after the next restart.
        left = host.exec("sh", "-c", "ls /etc/systemd/system | grep -c pqtk-ssh-revert; true")
        assert left.stdout.strip() == "0", name


def test_an_unknown_profile_stops_with_a_reason(fleet: Fleet) -> None:
    fleet.baseline()
    output = fleet.harden("-e", "pqtk_profile=cnsa", check=False)
    assert "the SSH role has no profile 'cnsa'" in output
    for name, host in fleet.hosts.items():
        assert content(host) == fleet.original[name], name
