"""Spec 07, Part 1: the assess playbook (SSH-R1, SSH-R15, SSH-R19).

The hosts are systemd containers with the OpenSSH package of each distribution.
The proof of each report field is the host itself: `sshd -T`, `ssh -G`, and a real
key exchange with `ssh -vv`.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pqtk_harness import Container, Harness

# name -> (OpenSSH version, class of the server list, client has a hybrid, the role can run)
HOSTS = {
    "ubuntu22": ("8.9", "classical first", True, True),
    "ubuntu24": ("9.6", "hybrid first", True, True),
    "debian13": ("10.0", "hybrid first", True, True),
    "rocky9": ("9.9", "classical", False, True),
    "al2023": ("9.9", "classical", False, True),
    "alma10": ("9.9", "hybrid first", True, True),
    "al2": ("7.4", "classical", False, False),
}
HYBRID = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")
WATCHED = "/etc/ssh /etc/crypto-policies /home/admin/.ssh /etc/systemd/system"


def tree_state(host: Container) -> str:
    """The name, size, mode, and modification time of each file that a playbook could change."""
    return host.exec("sh", "-c", f"find {WATCHED} -exec stat -c '%n %s %a %Y' {{}} + 2>/dev/null"
                     " | sort").stdout  # fmt: skip


@pytest.fixture(scope="module")
def hosts(
    harness: Harness, ansible_image: str, ssh_host_image: Callable[[str], str]
) -> Iterator[dict[str, Container]]:
    yield {name: harness.start_ssh_host(ssh_host_image(name), name) for name in HOSTS}


@pytest.fixture(scope="module")
def assessed(harness: Harness, hosts: dict[str, Container]) -> dict[str, Any]:
    before = {name: tree_state(host) for name, host in hosts.items()}
    run = harness.ansible_playbook("ssh-assess.yml", list(hosts))
    after = {name: tree_state(host) for name, host in hosts.items()}
    report: dict[str, Any] = json.loads(harness.ansible_shell("cat pqtk-ssh-report.json").stdout)
    return {
        "report": report,
        "table": harness.ansible_shell("cat pqtk-ssh-report.txt").stdout,
        "output": run.stdout,
        "before": before,
        "after": after,
    }


def server_class(classes: list[str]) -> str:
    if "hybrid" not in classes:
        return "classical"
    return "hybrid first" if classes[0] == "hybrid" else "classical first"


def test_the_report_has_each_host(assessed: dict[str, Any]) -> None:
    report = assessed["report"]
    assert report["schema"] == 1
    assert sorted(report["hosts"]) == sorted(HOSTS)
    assert report["not_reached"] == []
    for entry in report["hosts"].values():
        assert entry["errors"] == []


@pytest.mark.parametrize("name", list(HOSTS))
def test_the_assess_playbook_changes_no_file(assessed: dict[str, Any], name: str) -> None:
    assert assessed["before"][name] == assessed["after"][name]
    assert "changed=0" in next(
        line for line in assessed["output"].splitlines() if line.startswith(name + " ")
    )


@pytest.mark.parametrize("name", list(HOSTS))
def test_the_server_fields_equal_the_host(
    hosts: dict[str, Container], assessed: dict[str, Any], name: str
) -> None:
    version, expected_class, _, _ = HOSTS[name]
    entry = assessed["report"]["hosts"][name]
    assert entry["openssh_version"] == version
    effective = hosts[name].exec("sh", "-c", "sshd -T 2>/dev/null").stdout.lower().splitlines()
    for option in ("kexalgorithms", "hostkeyalgorithms"):
        on_host = next(line for line in effective if line.startswith(option + " "))
        listed = [n for n in on_host.split(" ", 1)[1].split(",")
                  if not n.startswith(("ext-info", "kex-strict"))]  # fmt: skip
        assert entry["server"][option] == listed
    assert entry["server"]["pubkeyacceptedalgorithms"]
    classes = entry["server"]["kex_classes"]
    assert len(classes) == len(entry["server"]["kexalgorithms"])
    for algorithm, cls in zip(entry["server"]["kexalgorithms"], classes, strict=True):
        assert cls == ("hybrid" if algorithm in HYBRID else "classical")
    assert server_class(classes) == expected_class


@pytest.mark.parametrize("name", list(HOSTS))
def test_the_probe_field_equals_a_real_key_exchange(
    harness: Harness, hosts: dict[str, Container], assessed: dict[str, Any], name: str
) -> None:
    """The outside check: the probe result in the report, and `ssh -vv` from the controller."""
    entry = assessed["report"]["hosts"][name]
    probe = entry["probe"]
    assert probe["ok"] is True
    login = harness.ssh_login(name, "true", "LogLevel=DEBUG1")
    assert login.returncode == 0, login.stdout
    negotiated = next(
        line.split(": ")[-1] for line in login.stdout.splitlines() if "kex: algorithm:" in line
    )
    # The controller has OpenSSH 10.0, and the probe predicts for the 10.3 client.
    # Their lists start with the same three hybrid algorithms.
    assert probe["predicted_kex"] == negotiated
    assert probe["predicted_kex_class"] == ("hybrid" if negotiated in HYBRID else "classical")


@pytest.mark.parametrize("name", list(HOSTS))
def test_the_client_field_equals_the_client_of_the_host(
    hosts: dict[str, Container], assessed: dict[str, Any], name: str
) -> None:
    """SSH-R19: the report names a host whose own SSH client has no hybrid algorithm."""
    _, _, has_hybrid, _ = HOSTS[name]
    entry = assessed["report"]["hosts"][name]
    on_host = (
        hosts[name]
        .exec("sh", "-c", "ssh -G localhost 2>/dev/null | grep -i '^kexalgorithms '")
        .stdout
    )
    assert entry["client"]["kexalgorithms"] == on_host.split()[1].split(",")
    assert entry["client"]["has_hybrid"] is has_hybrid
    told = any("client of this host offers no hybrid" in text for text in entry["findings"])
    assert told is not has_hybrid


@pytest.mark.parametrize("name", list(HOSTS))
def test_each_key_has_a_class(
    hosts: dict[str, Container], assessed: dict[str, Any], name: str
) -> None:
    """SSH-R15: every key of these hosts is classical, and the report says so."""
    entry = assessed["report"]["hosts"][name]
    # The keys that the server uses, not each file in the directory.
    used = hosts[name].exec("sh", "-c", "sshd -T 2>/dev/null | sed -n 's/^hostkey //p'").stdout
    assert sorted(key["file"] for key in entry["host_keys"]) == sorted(
        file + ".pub" for file in used.split()
    )
    assert entry["host_keys"]
    for key in entry["host_keys"]:
        assert key["class"] == "classical"
        assert key["bits"] > 0
        assert key["type"] in {"RSA", "ECDSA", "ED25519", "DSA"}
    assert any("Each host key is classical" in text for text in entry["findings"])
    # The key of this test run, in the account `admin`.
    assert [
        (key["owner"], key["file"], key["type"], key["class"], key["weak"])
        for key in entry["user_keys"]
    ] == [("admin", "/home/admin/.ssh/authorized_keys", "ED25519", "classical", False)]


def test_a_weak_key_is_marked(harness: Harness, hosts: dict[str, Container]) -> None:
    """A 2048-bit RSA user key is `weak`; its class is `classical`, as for each other key."""
    host = hosts["debian13"]
    host.exec("sh", "-c", "ssh-keygen -q -t rsa -b 2048 -N '' -f /tmp/weak"
              " && cat /tmp/weak.pub >> /home/admin/.ssh/authorized_keys")  # fmt: skip
    try:
        harness.ansible_playbook("ssh-assess.yml", ["debian13"])
        report = json.loads(harness.ansible_shell("cat pqtk-ssh-report.json").stdout)
    finally:
        host.exec("sh", "-c", "sed -i '$d' /home/admin/.ssh/authorized_keys; rm -f /tmp/weak*")
    keys = report["hosts"]["debian13"]["user_keys"]
    assert [(key["type"], key["bits"], key["class"], key["weak"]) for key in keys] == [
        ("ED25519", 256, "classical", False),
        ("RSA", 2048, "classical", True),
    ]
    assert any("1 user key(s) are weak" in t for t in report["hosts"]["debian13"]["findings"])


@pytest.mark.parametrize("name", list(HOSTS))
def test_the_report_says_whether_the_role_can_run(assessed: dict[str, Any], name: str) -> None:
    """SSH-R10: a host below OpenSSH 8.9 is in the report, with the reason."""
    _, _, _, can_run = HOSTS[name]
    entry = assessed["report"]["hosts"][name]
    assert entry["role_supported"] is can_run
    stopped = [text for text in entry["findings"] if "hardening role changes nothing" in text]
    assert bool(stopped) is not can_run
    if name == "al2":
        assert stopped == [
            "OpenSSH 7.4 is older than 8.9. The hardening role changes nothing on this host."
        ]
        assert entry["kex_hybrid_supported"] == []


def test_a_user_key_has_its_last_use_from_the_log(
    harness: Harness, hosts: dict[str, Container]
) -> None:
    """SSH-R8: the key of this run logged in; a second key in the file never did."""
    host = hosts["debian13"]
    host.exec("sh", "-c", "ssh-keygen -q -t ed25519 -N '' -f /tmp/unused"
              " && cat /tmp/unused.pub >> /home/admin/.ssh/authorized_keys")  # fmt: skip
    try:
        harness.ansible_playbook("ssh-assess.yml", ["debian13", "al2"])
        report = json.loads(harness.ansible_shell("cat pqtk-ssh-report.json").stdout)
        text = harness.ansible_shell("cat pqtk-ssh-user-keys.txt").stdout
    finally:
        host.exec("sh", "-c", "sed -i '$d' /home/admin/.ssh/authorized_keys; rm -f /tmp/unused*")
    entry = report["hosts"]["debian13"]
    assert entry["key_use_log"] == "journal"
    used, unused = entry["user_keys"]
    assert used["last_use"] and used["last_use"].startswith("20"), used
    assert unused["last_use"] is None
    # The test host of Amazon Linux 2 has no log of sshd. The report does not guess.
    old = report["hosts"]["al2"]
    assert old["key_use_log"] is None
    assert [key["last_use"] for key in old["user_keys"]] == [None]
    lines = [line for line in text.splitlines() if line.startswith("debian13 ")]
    assert f"last use: {used['last_use']}" in lines[0]
    assert "last use: no login in the log" in lines[1]
    assert "Keys: 3. Hybrid: 0. Classical: 3. Weak today: 0." in text
    assert "ssh-keygen -t mldsa44-ed25519" in text
    assert "Hosts that know the PQ key type: none." in text
    assert "safe" not in text.lower()


def test_the_table_has_one_row_per_host(assessed: dict[str, Any]) -> None:
    table = assessed["table"].splitlines()
    assert table[0].split()[:2] == ["host", "OpenSSH"]
    for name, (version, expected_class, has_hybrid, can_run) in HOSTS.items():
        row = next(line for line in table if line.startswith(name + " "))
        assert version in row
        assert expected_class in row
        assert row.rstrip().endswith("can run" if can_run else "stops")
        assert ("  yes  " in row) is has_hybrid
    assert "safe" not in assessed["table"].lower()


def test_check_mode_gives_the_same_report(harness: Harness, hosts: dict[str, Container]) -> None:
    """SSH-R12: `--check` reads the same facts and changes nothing."""
    harness.ansible_shell("rm -f pqtk-ssh-report.json")
    run = harness.ansible_playbook("ssh-assess.yml", ["debian13", "rocky9"], "--check")
    assert "failed=0" in run.stdout
    report = json.loads(harness.ansible_shell("cat pqtk-ssh-report.json").stdout)
    assert sorted(report["hosts"]) == ["debian13", "rocky9"]
