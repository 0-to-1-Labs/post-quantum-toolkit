"""Spec 03, methods B and C.

Method B: a static nginx with OpenSSL 3.5 inside the binary, on a host with no container
runtime (DST-R2 to DST-R7, DST-R9 to DST-R11). Method C: the role stops with the reason.
The hosts are systemd containers of the three distributions with the stock nginx on
port 443. The tests run in the order of the file.
"""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.versions import REPO_ROOT
from tests.e2e import distro_hosts
from tests.e2e.test_frontend_method_a import HYBRID, UNCHANGED, Fleet, tls_backend
from tests.e2e.test_ssh_harden import recap

BUILD_DIR = REPO_ROOT / "target" / "static-nginx"
NGINX = "/opt/pqtk/nginx/sbin/nginx"


def build_static_nginx(harness: Harness) -> tuple[str, str]:
    """Build the archive of tools/static-nginx and put it into the work volume of the
    controller. Return its path there and its SHA-256 checksum."""
    context = REPO_ROOT / "tools" / "static-nginx"
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    docker("build", "-q", "-f", str(context / "Dockerfile"), "-o", f"type=local,dest={BUILD_DIR}",
           str(context), timeout=3600)  # fmt: skip
    (archive,) = sorted(BUILD_DIR.glob("pqtk-nginx-static-*.tar.gz"))
    harness.ansible_shell("true")
    docker(
        "run", "--rm", "-v", f"pqtkt-{harness.run_id}-ansible:/work",
        "-v", f"{BUILD_DIR}:/src:ro", harness.toolbox_image,
        "cp", f"/src/{archive.name}", "/work/static-nginx.tar.gz",
    )  # fmt: skip
    checksum = harness.ansible_shell("sha256sum static-nginx.tar.gz | cut -d' ' -f1").stdout.strip()
    # The build writes the same checksum beside the archive.
    assert (BUILD_DIR / f"{archive.name}.sha256").read_text().split()[0] == checksum
    return "/work/static-nginx.tar.gz", checksum


@pytest.fixture(scope="module")
def fleet(harness: Harness, ansible_image: str) -> Iterator[Fleet]:
    hosts: dict[str, Container] = {
        name: distro_hosts.start(harness, name, runtime="none") for name in distro_hosts.HOSTS
    }
    archive, checksum = build_static_nginx(harness)
    args = ["-e", "pqtk_frontend_method=b",
            "-e", f"pqtk_frontend_binary_archive={archive}",
            "-e", f"pqtk_frontend_binary_sha256={checksum}",
            "-e", "pqtk_config_command='python3 -m pqtk_config.cli'"]  # fmt: skip
    yield Fleet(harness, hosts, args)


def no_runtime(fleet: Fleet, name: str) -> None:
    assert fleet.sh(name, "command -v docker podman | wc -l").strip() == "0", name


def test_check_mode_prints_the_plan_and_makes_no_change(fleet: Fleet) -> None:
    """DST-R3."""
    out = fleet.apply("--check")
    assert "Plan, method b." in out and "TLS fragment of pqtk-config" in out
    for name in fleet.hosts:
        assert recap(out)[name]["changed"] == 1, name
        fleet.clean(name)
        assert fleet.sh(name, "ls /opt/pqtk /etc/pqtk-frontend 2>/dev/null | wc -l").strip() == "0"


def test_apply_gives_a_hybrid_group_with_the_static_binary(fleet: Fleet) -> None:
    """DST-R2, DST-R4, DST-R7, DST-R10, DST-R11."""
    out = fleet.apply()
    rows = recap(out)
    for name in fleet.hosts:
        assert rows[name]["failed"] == 0 and rows[name]["changed"] > 0, name
        assert fleet.group(name) == HYBRID and fleet.group(name, 8443) == HYBRID, name
        check = fleet.harness.probe("check", "--profile", "pq-required", f"{name}:443")
        assert check.exit_code == 0, check.stdout
        assert fleet.units(name) == ["active", "active", "inactive"], name
        # The binary has its own OpenSSL 3.5; the system has its OpenSSL 3.0 as before.
        version = fleet.sh(name, f"{NGINX} -V 2>&1")
        assert "nginx version: nginx/1.30." in version and "built with OpenSSL 3.5." in version
        assert fleet.sh(name, f"ldd {NGINX} | grep -c -E 'libssl|libcrypto'; true").strip() == "0"
        assert fleet.sh(name, UNCHANGED) == fleet.unchanged[name], name
        assert fleet.sh(name, "openssl version").startswith("OpenSSL 3.0."), name
        # No container runtime came to the host, and the key file is as before.
        no_runtime(fleet, name)
        assert fleet.sh(name, f"stat -c '%a %U %G' {distro_hosts.KEY}").strip() == "600 root root"
        # DST-R10: the TLS settings are the fragment of the config generator.
        fragment = fleet.sh(name, "cat /etc/pqtk-frontend/tls-fragment.conf")
        assert fragment.startswith("# pqtk-config ") and "profile pq-required" in fragment
        assert "ssl_ecdh_curve X25519MLKEM768" in fragment
        # DST-R11: the old server gets the address of the client.
        answer = fleet.harness.curl(f"https://{name}/whoami")
        assert answer.body.startswith("old server; client 127.0.0.1; forwarded for 1"), answer.body
        # The access log of the front end has the negotiated group.
        log = fleet.sh(name, "tail -n 1 /var/log/pqtk-frontend/access.log")
        assert '"tls_group":"X25519MLKEM768"' in log and '"path":"/whoami"' in log, log
    again = recap(fleet.apply())
    for name in fleet.hosts:
        assert again[name]["changed"] == 0 and again[name]["failed"] == 0, name


def test_the_profile_compat_lets_a_client_with_openssl_3_0_connect(fleet: Fleet) -> None:
    """The `curl` of each host has OpenSSL 3.0. Under pq-required it cannot connect to the
    front end; under compat it can, with a classical group."""
    for name in fleet.hosts:
        refused = fleet.sh(
            name, "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/whoami"
        )
        assert refused.strip() == "000", name
    rows = recap(fleet.apply("-e", "pqtk_profile=compat"))
    for name in fleet.hosts:
        assert rows[name]["failed"] == 0 and rows[name]["changed"] > 0, name
        assert fleet.group(name) == HYBRID, name
        body = fleet.sh(name, "curl -sk https://127.0.0.1:8443/whoami")
        assert body.startswith("old server; client 127.0.0.1"), name
        log = fleet.sh(name, "tail -n 1 /var/log/pqtk-frontend/access.log")
        assert '"tls_group":"X25519MLKEM768"' not in log and '"tls_group":"' in log, log
    assert all(row["failed"] == 0 for row in recap(fleet.apply()).values())


def test_the_rollback_playbook_removes_the_static_front_end(fleet: Fleet) -> None:
    """DST-R6."""
    rows = recap(fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts)).stdout)
    for name in fleet.hosts:
        assert rows[name]["failed"] == 0 and rows[name]["changed"] == 1, name
        fleet.clean(name)
        assert (
            fleet.sh(name, "ls -d /opt/pqtk/nginx /etc/pqtk-frontend 2>/dev/null | wc -l").strip()
            == "0"
        )
    out = fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts)).stdout
    assert "This host has no PQTK front end. Nothing to roll back." in out


def test_a_changed_archive_stops_the_role_before_it_unpacks(fleet: Fleet) -> None:
    """DST-R9, the part that is possible with no release yet."""
    args = [arg if "binary_sha256" not in arg else "pqtk_frontend_binary_sha256=" + "0" * 64
            for arg in fleet.args]  # fmt: skip
    out = fleet.harness.ansible_playbook(
        "frontend-apply.yml", list(fleet.hosts), *args, check=False
    ).stdout
    assert "Check the checksum of the archive on the host" in out
    for name in fleet.hosts:
        assert recap(out)[name]["failed"] == 1, name
        fleet.clean(name)
        assert fleet.sh(name, "ls -d /opt/pqtk/nginx 2>/dev/null | wc -l").strip() == "0"


def test_the_port_move_goes_back_after_a_restart_of_the_host_in_the_window(fleet: Fleet) -> None:
    """DST-R16: the playbook stops after the port move, and the host restarts. The timer is
    on disk, so the old server has the public port again after the restart."""
    out = fleet.apply(
        "--skip-tags", "pqtk_frontend_confirm", "-e", "pqtk_frontend_confirm_seconds=45"
    )
    assert all(row["failed"] == 0 for row in recap(out).values())
    name = "debian12"
    assert fleet.group(name) == HYBRID
    docker("restart", fleet.hosts[name].name, timeout=120)
    deadline = time.monotonic() + 180
    while True:
        run = fleet.harness.probe("tls", f"{name}:443", "--json")
        if run.exit_code == 0 and run.json.get("negotiated_group") == "X25519":
            break
        assert time.monotonic() < deadline, "the public port did not go back after the restart"
        time.sleep(3)
    # The front end itself is up again after the restart, on its own port; only the port
    # move is gone. No unit file of the timer is left.
    assert fleet.group(name, 8443) == HYBRID
    assert (
        fleet.sh(name, "ls /etc/systemd/system | grep -c pqtk-frontend-revert; true").strip() == "0"
    )
    fleet.harness.ansible_playbook("frontend-rollback.yml", list(fleet.hosts))
    for host in fleet.hosts:
        fleet.clean(host)


def test_an_old_server_with_tls_only_can_be_the_backend(fleet: Fleet) -> None:
    """DST-R19, with the static nginx."""
    tls_backend(fleet)


def test_method_c_stops_with_the_reason_and_changes_nothing(fleet: Fleet) -> None:
    out = fleet.harness.ansible_playbook(
        "frontend-apply.yml", list(fleet.hosts), "-e", "pqtk_frontend_method=c", check=False
    ).stdout
    assert "Method c is not available." in out and "Use method a (a container)" in out
    for name in fleet.hosts:
        assert recap(out)[name]["failed"] == 1, name
        fleet.clean(name)
