"""`pqtk-config detect` against real servers (GEN-R5, GEN-R16; plan M4.6 and M4.11)."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest

from pqtk_config import detect, generate
from pqtk_harness import Harness
from pqtk_harness.harness import docker
from pqtk_harness.versions import pinned

# (pin, server, version, TLS library, library version): the known content of each official image.
KNOWN = [
    ("NGINX_IMAGE", "nginx", "1.31.10", "openssl", "3.5.9"),
    ("NGINX_STABLE_IMAGE", "nginx", "1.30.8", "openssl", "3.5.9"),
    ("HAPROXY_IMAGE", "haproxy", "3.3.19", "openssl", "3.5.9"),
    ("HAPROXY_LTS_IMAGE", "haproxy", "3.4.9", "openssl", "3.5.9"),
    ("CADDY_IMAGE", "caddy", "2.11.9", "go", "1.27.3"),
    ("HTTPD_IMAGE", "apache", "2.4.71", "openssl", "3.5.9"),
]


def image_runner(image: str) -> detect.Runner:
    """Run each version command in a new container of one official image."""

    def run(command: Sequence[str]) -> str | None:
        result = subprocess.run(
            ["docker", "run", "--rm", "--entrypoint", command[0], image, *command[1:]],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=120,
            check=False,
        )
        return result.stdout if result.returncode == 0 else None

    return run


@pytest.mark.parametrize("known", KNOWN, ids=lambda known: known[0])
def test_detect_reads_the_versions_of_each_official_image(
    known: tuple[str, str, str, str, str],
) -> None:
    pin, server, version, lib, lib_version = known
    found = [f for f in detect.detect(image_runner(pinned(pin))) if f.server == server]
    assert len(found) == 1, found
    assert found[0].server_version.startswith(version)
    assert (found[0].tls_lib, found[0].tls_lib_version) == (lib, lib_version)
    # The versions that `detect` reads are in the tested range of the generator.
    fragment = generate(server, found[0].server_version, lib, lib_version, "compat")
    assert fragment.verified is True


# -- detect --ssh -------------------------------------------------------------

SSH_HOST = "pqtk-detect-test"


@pytest.fixture(scope="module")
def ssh_server(harness: Harness, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """An OpenSSH server container with nginx. Return an ssh configuration file for it.

    The key pair is made for this run, in a temporary directory.
    """
    for program in ("ssh", "ssh-keygen"):
        if shutil.which(program) is None:
            pytest.skip(f"this host has no {program}")
    home = tmp_path_factory.mktemp("ssh")
    key = home / "id_test"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=60
    )
    container = harness.start(
        pinned("OPENSSH_10_IMAGE"),
        "sshhost",
        certs=False,
        env={"USER_NAME": "tester", "PUBLIC_KEY": key.with_suffix(".pub").read_text().strip()},
        docker_args=["-p", "127.0.0.1::2222"],
    )
    container.exec("apk", "add", "--no-cache", "nginx")
    port = docker("port", container.name, "2222/tcp").stdout.strip().rpartition(":")[2]
    config = home / "config"
    config.write_text(
        f"Host {SSH_HOST}\n  HostName 127.0.0.1\n  Port {port}\n  User tester\n"
        f"  IdentityFile {key}\n  IdentitiesOnly yes\n  BatchMode yes\n"
        f"  UserKnownHostsFile {home / 'known_hosts'}\n  StrictHostKeyChecking accept-new\n"
    )
    deadline = time.monotonic() + 60
    while True:
        ready = subprocess.run(
            ["ssh", "-F", str(config), "--", SSH_HOST, "true"],
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        if ready.returncode == 0:
            break
        assert time.monotonic() < deadline, f"no ssh login:\n{ready.stderr}\n{container.logs()}"
        time.sleep(1)
    home.joinpath("container").write_text(container.name)
    yield config


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "absent"


def test_detect_over_ssh_reads_the_same_versions_as_a_local_run(ssh_server: Path) -> None:
    container = ssh_server.with_name("container").read_text()
    local = docker("exec", container, "nginx", "-V").stdout
    known_hosts = Path.home() / ".ssh" / "known_hosts"
    before = digest(known_hosts)
    files_before = sorted(p.name for p in ssh_server.parent.iterdir())

    result = subprocess.run(
        [sys.executable, "-m", "pqtk_config.cli", "detect", "--ssh", SSH_HOST,
         "--ssh-config", str(ssh_server), "--format", "json"],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
    (found,) = json.loads(result.stdout)["servers"]
    assert found["server"] == "nginx"
    assert f"nginx/{found['server_version']}" in local
    assert f"OpenSSL {found['tls_lib_version']}" in local

    # The tool stores nothing: no credential, and no known_hosts entry of its own.
    assert digest(known_hosts) == before
    assert sorted(p.name for p in ssh_server.parent.iterdir()) == files_before


def test_detect_over_ssh_refuses_a_host_that_looks_like_an_option(ssh_server: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "pqtk_config.cli", "detect", "--ssh", "-oProxyCommand=touch x",
         "--ssh-config", str(ssh_server)],
        capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    assert result.returncode == 64
    assert "not a valid ssh host" in result.stderr
