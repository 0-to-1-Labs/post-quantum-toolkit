"""Spec 03, method A: a spec 01 image as the TLS front end of an old distribution.

DST-R1 to DST-R9, DST-R11, DST-R14. The hosts are systemd containers of Debian 12,
Ubuntu 22.04 (both with Podman), and Ubuntu 24.04 (with Docker), each with the stock
nginx of the release on port 443. The tests run in the order of the file.
Each proof is a real handshake from another container on the network.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import NGINX, ImageSpec
from pqtk_harness.versions import REPO_ROOT
from tests.e2e import distro_hosts
from tests.e2e.test_ssh_harden import recap

HYBRID = "X25519MLKEM768"
STATE = "/var/lib/pqtk-frontend"
# What the role must not change: the OpenSSL package, and the config of the old server.
UNCHANGED = (
    "dpkg-query -W -f='${Version}\\n' openssl libssl3 libssl3t64 2>/dev/null;"
    " nginx -T 2>/dev/null | sha256sum"
)
KEY_STATE = f"stat -c '%a %U %G' {distro_hosts.KEY}"


class Fleet:
    def __init__(self, harness: Harness, hosts: dict[str, Container], args: list[str]) -> None:
        self.harness, self.hosts, self.args = harness, hosts, args
        self.unchanged = {name: self.sh(name, UNCHANGED) for name in hosts}

    def sh(self, name: str, script: str) -> str:
        return self.hosts[name].exec("sh", "-c", script, check=False).stdout

    def apply(self, *args: str, check: bool = True) -> str:
        return self.harness.ansible_playbook(
            "frontend-apply.yml", list(self.hosts), *self.args, *args, check=check
        ).stdout

    def group(self, name: str, port: int = 443) -> str:
        """The group that the probe negotiates with one port of a host, from outside."""
        run = self.harness.probe("tls", f"{name}:{port}", "--json")
        return str(run.json.get("negotiated_group"))

    def units(self, name: str) -> list[str]:
        return self.sh(
            name, "systemctl is-active pqtk-frontend pqtk-frontend-port pqtk-frontend-revert.timer"
        ).split()

    def clean(self, name: str) -> None:
        """The state of a host with no front end: the old server, its key, and no unit."""
        assert self.group(name) == "X25519", name
        assert self.units(name) == ["inactive", "inactive", "inactive"], name
        assert self.sh(name, KEY_STATE).strip() == "600 root root", name
        assert self.sh(name, "ls /etc/systemd/system | grep -c pqtk-frontend; true").strip() == "0"
        assert self.sh(name, UNCHANGED) == self.unchanged[name], name


@pytest.fixture(scope="module")
def fleet(
    harness: Harness, ansible_image: str, build_image: Callable[[ImageSpec], str]
) -> Iterator[Fleet]:
    hosts = {name: distro_hosts.start(harness, name) for name in distro_hosts.HOSTS}
    archive, checksum = distro_hosts.image_archive(harness, build_image(NGINX))
    args = ["-e", f"pqtk_frontend_image_archive={archive}",
            "-e", f"pqtk_frontend_image_archive_sha256={checksum}"]  # fmt: skip
    yield Fleet(harness, hosts, args)


def test_assess_finds_the_old_server_and_a_classical_group(fleet: Fleet) -> None:
    """DST-R8."""
    fleet.harness.ansible_playbook("frontend-assess.yml", list(fleet.hosts))
    report = json.loads(fleet.harness.ansible_shell("cat pqtk-frontend-report.json").stdout)
    table = fleet.harness.ansible_shell("cat pqtk-frontend-report.txt").stdout
    for name, (_, runtime) in distro_hosts.HOSTS.items():
        entry = report["hosts"][name]
        assert entry["supported"] is True and entry["openssl"].startswith("3.0.")
        assert entry["openssl_has_hybrid"] is False
        assert [server["name"] for server in entry["servers"]] == ["nginx"]
        assert {"port": 443, "program": "nginx"} in entry["listeners"]
        assert entry["certificates"] == [{"server": "nginx", "file": distro_hosts.CERT}]
        assert entry["key_files"] == [{"server": "nginx", "file": distro_hosts.KEY}]
        assert runtime in [item["name"] for item in entry["runtimes"]]
        assert entry["frontend"] is None
        (probe,) = entry["probes"]
        assert (probe["port"], probe["negotiated_group"], probe["group_class"]) == (
            443, "X25519", "classical",
        )  # fmt: skip
        assert any("has no hybrid group" in text for text in entry["findings"])
        assert any("Port 443: the probe negotiated X25519" in text for text in entry["findings"])
        assert f"{name} " in table
    # No content of the key file is in the report: only its path.
    key = fleet.sh("debian12", f"sed -n 2p {distro_hosts.KEY}").strip()
    assert key and key not in json.dumps(report)


@pytest.mark.parametrize("name", list(distro_hosts.HOSTS))
def test_the_facts_script_runs_alone_on_a_host_with_no_ansible(fleet: Fleet, name: str) -> None:
    """DST-R14: the shell script, with `--text`."""
    script = "ansible/roles/pqtk_frontend_facts/files/pqtk-frontend-facts.sh"
    text = docker(
        "exec", "-i", fleet.hosts[name].name,
        "sh", "-c", "cat > /tmp/facts.sh; sh /tmp/facts.sh --text",
        stdin=(REPO_ROOT / script).read_text(),
    ).stdout  # fmt: skip
    assert "OpenSSL:       3.0." in text
    assert "Server:        nginx " in text
    assert f"Key file:      {distro_hosts.KEY} (nginx)" in text
    assert "Finding: this OpenSSL has no hybrid group." in text
    assert "443(nginx)" in text


def test_check_mode_prints_the_plan_and_makes_no_change(fleet: Fleet) -> None:
    """DST-R3."""
    out = fleet.apply("--check")
    rows = recap(out)
    assert "Plan, method a." in out and "one nftables rule" in out
    assert "The config of the old server and the OpenSSL package do not change." in out
    for name in fleet.hosts:
        assert rows[name]["changed"] == 1 and rows[name]["failed"] == 0, name
        fleet.clean(name)
        assert fleet.sh(name, f"ls {STATE} 2>&1 | head -1").startswith("ls: cannot access")


def test_apply_gives_a_hybrid_group_on_the_public_port(fleet: Fleet) -> None:
    """DST-R2, DST-R4, DST-R7, DST-R11: one run, then the facts of each host."""
    out = fleet.apply()
    rows = recap(out)
    assert "fits the profile pq-required" in out
    for name, (_, runtime) in distro_hosts.HOSTS.items():
        assert rows[name]["failed"] == 0 and rows[name]["changed"] > 0, name
        assert fleet.group(name) == HYBRID and fleet.group(name, 8443) == HYBRID, name
        check = fleet.harness.probe("check", "--profile", "pq-required", f"{name}:443")
        assert check.exit_code == 0, check.stdout
        assert fleet.units(name) == ["active", "active", "inactive"], name
        assert f"/usr/bin/{runtime} run" in fleet.sh(
            name, "cat /etc/systemd/system/pqtk-frontend.service"
        )
        # The system OpenSSL and the config of the old server are as before (DST-R2).
        assert fleet.sh(name, UNCHANGED) == fleet.unchanged[name], name
        # The key is in its place, with a group for the front end. No copy exists.
        assert fleet.sh(name, KEY_STATE).strip() == "640 root pqtk-cert", name
        digest = fleet.sh(name, f"sha256sum < {distro_hosts.KEY}").split()[0]
        copies = fleet.sh(
            name, "find /etc /var/lib/pqtk-frontend /opt /root /tmp -xdev -type f -size -20k"
            " -exec sha256sum {} + 2>/dev/null | grep -c " + digest + "; true",
        ).strip()  # fmt: skip
        assert copies == "1", name
        # A request from outside reaches the old server through the front end, and the old
        # server gets the address of the client in X-Forwarded-For (DST-R11).
        answer = fleet.harness.curl(f"https://{name}/whoami", "-k")
        assert answer.exit_code == 0, answer.body
        assert answer.body.startswith("old server; client 127.0.0.1; forwarded for 1"), answer.body
        assert "forwarded for 127." not in answer.body
        # The old server still has its own port for a connection on the host itself.
        local = fleet.sh(name, "curl -sk https://127.0.0.1/whoami")
        assert local.startswith("old server; client 127.0.0.1; forwarded for \n"), local
    # DST-R7: a second run changes nothing.
    again = recap(fleet.apply())
    for name in fleet.hosts:
        assert again[name]["changed"] == 0 and again[name]["failed"] == 0, name


def test_assess_shows_the_front_end(fleet: Fleet) -> None:
    fleet.harness.ansible_playbook("frontend-assess.yml", list(fleet.hosts))
    report = json.loads(fleet.harness.ansible_shell("cat pqtk-frontend-report.json").stdout)
    for name in fleet.hosts:
        entry = report["hosts"][name]
        assert entry["frontend"] == {"method": "a", "active": True, "port_moved": True}
        groups = {probe["port"]: probe["negotiated_group"] for probe in entry["probes"]}
        assert groups == {443: HYBRID, 8443: HYBRID}
        assert not any("the probe negotiated" in text for text in entry["findings"])


def test_the_rollback_playbook_restores_the_old_state(fleet: Fleet) -> None:
    """DST-R6."""
    rows = recap(fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts)).stdout)
    for name in fleet.hosts:
        assert rows[name]["failed"] == 0 and rows[name]["changed"] == 1, name
        fleet.clean(name)
        assert fleet.harness.curl(f"https://{name}/whoami", "-k").body.startswith(
            "old server; client 1"
        )
    out = fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts)).stdout
    assert "This host has no PQTK front end. Nothing to roll back." in out


def test_a_failure_before_the_port_move_restores_the_old_state(fleet: Fleet) -> None:
    """DST-R4, DST-R5: the old server is not reachable as a backend, so the request on the
    test port fails. The public port never moves."""
    out = fleet.apply("-e", "pqtk_frontend_backend=127.0.0.1:9", check=False)
    rows = recap(out)
    assert "The old server has the public port, and the state from before the run is back." in out
    assert "Move the public port to the front end" not in out
    for name in fleet.hosts:
        assert rows[name]["failed"] == 1 and rows[name]["rescued"] == 1, name
        fleet.clean(name)


def test_a_changed_archive_stops_the_role_before_the_runtime_reads_it(fleet: Fleet) -> None:
    """DST-R9, the part that is possible with no release yet: the checksum of the archive."""
    args = [*fleet.args[:2], "-e", "pqtk_frontend_image_archive_sha256=" + "0" * 64]
    out = fleet.harness.ansible_playbook(
        "frontend-apply.yml", list(fleet.hosts), *args, check=False
    ).stdout
    assert "Check the checksum of the archive on the host" in out
    for name in fleet.hosts:
        assert recap(out)[name]["failed"] == 1, name
        fleet.clean(name)
    # An image name with no digest is refused before any step.
    out = fleet.harness.ansible_playbook(
        "frontend-apply.yml", list(fleet.hosts),
        "-e", "pqtk_frontend_image=example/pqtk-nginx:latest",
        check=False,
    ).stdout  # fmt: skip
    assert "needs the image in a form that cannot change" in out


def test_no_check_from_outside_in_time_moves_the_public_port_back(fleet: Fleet) -> None:
    """DST-R5: the playbook stops after the port move, as a lost controller does. The timer
    on each host gives the old server its port again; the front end stays for a new try."""
    out = fleet.apply(
        "--skip-tags", "pqtk_frontend_confirm", "-e", "pqtk_frontend_confirm_seconds=20"
    )
    assert all(row["failed"] == 0 for row in recap(out).values())
    moved = {name: fleet.group(name) for name in fleet.hosts}
    deadline = time.monotonic() + 90
    pending = set(fleet.hosts)
    while pending and time.monotonic() < deadline:
        pending = {name for name in pending if fleet.group(name) != "X25519"}
        time.sleep(2)
    assert not pending, f"the public port did not move back on {sorted(pending)}"
    assert HYBRID in moved.values()
    for name in fleet.hosts:
        assert fleet.units(name) == ["active", "inactive", "inactive"], name
        assert fleet.group(name, 8443) == HYBRID, name
    # A new run sees that the port is not moved, and finishes the work.
    rows = recap(fleet.apply())
    for name in fleet.hosts:
        assert rows[name]["failed"] == 0 and fleet.group(name) == HYBRID, name


def test_an_old_server_with_tls_only_can_be_the_backend_on_the_host_itself(fleet: Fleet) -> None:
    """DST-R19 with method a: `on` and a loopback backend. The image makes a classical hop
    there (IMG-R45). `verify`, and a backend on another host, stop with the reason."""
    fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts))
    out = fleet.apply(
        "-e", "pqtk_frontend_backend=127.0.0.1:443", "-e", "pqtk_frontend_backend_tls=on"
    )
    rows = recap(out)
    for name in fleet.hosts:
        assert rows[name]["failed"] == 0, name
        assert fleet.group(name) == HYBRID, name
        answer = fleet.harness.curl(f"https://{name}/whoami")
        assert answer.body.startswith("old server; client 127.0.0.1; forwarded for 1"), answer.body
        logs = fleet.sh(name, "journalctl -u pqtk-frontend --no-pager -n 60")
        assert "limit: the backend hop is classical TLS with no certificate check" in logs, name
    fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts))
    for extra in (
        ["-e", "pqtk_frontend_backend=127.0.0.1:443", "-e", "pqtk_frontend_backend_tls=verify",
         "-e", f"pqtk_frontend_backend_ca={distro_hosts.CERT}"],
        ["-e", "pqtk_frontend_backend=debian12:443", "-e", "pqtk_frontend_backend_tls=on"],
    ):  # fmt: skip
        refused = fleet.apply(*extra, check=False)
        assert "Method a can use a TLS backend only with pqtk_frontend_backend_tls=on" in refused
        for name in fleet.hosts:
            assert recap(refused)[name]["failed"] == 1, name
            fleet.clean(name)


def tls_backend(fleet: Fleet) -> None:
    """The steps of the TLS backend test, for method B: `on` makes no check of the backend
    certificate; `verify` checks it against a CA file and stops on a wrong one."""
    fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts))
    rows = recap(fleet.apply("-e", "pqtk_frontend_backend=127.0.0.1:443",
                             "-e", "pqtk_frontend_backend_tls=on"))  # fmt: skip
    for name in fleet.hosts:
        assert rows[name]["failed"] == 0, name
        assert fleet.group(name) == HYBRID, name
        answer = fleet.harness.curl(f"https://{name}/whoami")
        assert answer.body.startswith("old server; client 127.0.0.1; forwarded for 1"), answer.body
    # `verify`: the certificate of the test server is its own CA, and it has the host name.
    for name in fleet.hosts:
        fleet.harness.ansible_playbook("frontend-rollback.yml", [name])
        out = fleet.harness.ansible_playbook(
            "frontend-apply.yml", [name], *fleet.args,
            "-e", f"pqtk_frontend_backend={name}:443", "-e", "pqtk_frontend_backend_tls=verify",
            "-e", f"pqtk_frontend_backend_ca={distro_hosts.CERT}",
        ).stdout  # fmt: skip
        assert recap(out)[name]["failed"] == 0, name
        answer = fleet.harness.curl(f"https://{name}/whoami")
        assert answer.body.startswith("old server; client "), answer.body
    # A CA file that did not sign the backend certificate: no front end stays.
    name = "debian12"
    fleet.harness.ansible_playbook("frontend-rollback.yml", [name])
    fleet.sh(
        name,
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2"
        " -subj '/CN=another ca' -keyout /dev/null -out /etc/ssl/other-ca.crt 2>/dev/null",
    )
    out = fleet.harness.ansible_playbook(
        "frontend-apply.yml", [name], *fleet.args,
        "-e", f"pqtk_frontend_backend={name}:443", "-e", "pqtk_frontend_backend_tls=verify",
        "-e", "pqtk_frontend_backend_ca=/etc/ssl/other-ca.crt", check=False,
    ).stdout  # fmt: skip
    assert recap(out)[name]["failed"] == 1 and recap(out)[name]["rescued"] == 1
    fleet.clean(name)
    fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts))
    for host in fleet.hosts:
        fleet.clean(host)


def test_a_distribution_that_is_not_in_version_1_gets_a_reason_and_no_change(
    harness: Harness, fleet: Fleet, ssh_host_image: Callable[[str], str]
) -> None:
    """DST-R1: Debian 13 has OpenSSL 3.5 and needs no front end; the role says that it is
    not a distribution of version 1."""
    harness.start_ssh_host(ssh_host_image("debian13"), "debian13")
    out = harness.ansible_playbook("frontend-apply.yml", ["debian13"], *fleet.args).stdout
    assert "is not a distribution of version 1 of the role" in out
    assert recap(out)["debian13"]["changed"] == 0
