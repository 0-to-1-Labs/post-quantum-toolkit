"""M2.8: the SSH probe (PRB-R4).

The probe reads the server `KEXINIT` packet and predicts the key exchange of a
default OpenSSH 10.3 client. The proof is a real key exchange: `ssh -vv` from an
OpenSSH 10.3 client against the same server. Servers: OpenSSH 8.8, 9.9, and 10.3.
"""

from __future__ import annotations

import re
import subprocess
import time
from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness, names
from pqtk_harness.harness import docker
from pqtk_harness.versions import REPO_ROOT, pinned

PORT = 2222  # the port of the linuxserver.io image

# alias -> (image pin, version in the identification line, expected algorithm, class)
SERVERS = {
    "ssh8": ("OPENSSH_8_IMAGE", "OpenSSH_8.8", "curve25519-sha256", "classical"),
    "ssh9": ("OPENSSH_9_IMAGE", "OpenSSH_9.9", "mlkem768x25519-sha256", "hybrid"),
    "ssh10": ("OPENSSH_10_IMAGE", "OpenSSH_10.3", "mlkem768x25519-sha256", "hybrid"),
}
CLIENT = "OPENSSH_10_IMAGE"


@pytest.fixture(scope="module")
def servers(harness: Harness, probe_image: str) -> Iterator[dict[str, Container]]:
    started = {
        alias: harness.start(pinned(pin), alias, certs=False)
        for alias, (pin, _, _, _) in SERVERS.items()
    }
    # The image makes host keys at the first start. Wait for the listener.
    for alias in started:
        deadline = time.monotonic() + 90
        while harness.probe("ssh", f"{alias}:{PORT}", "--timeout", "2").exit_code != 0:
            assert time.monotonic() < deadline, f"no SSH listener at {alias}:{PORT}"
            time.sleep(0.5)
    yield started


@pytest.mark.parametrize("alias", list(SERVERS))
def test_the_prediction_equals_a_real_key_exchange(
    harness: Harness, servers: dict[str, Container], alias: str
) -> None:
    _, version, expected, expected_class = SERVERS[alias]
    run = harness.probe("ssh", f"{alias}:{PORT}", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    assert result["ok"] is True
    assert result["protocol"] == "ssh"
    assert result["server_version"].startswith(f"SSH-2.0-{version}")
    assert result["client"] == "OpenSSH 10.3"

    # The real client and the real key exchange.
    negotiated, server_list = harness.ssh_negotiated(pinned(CLIENT), alias, PORT)
    assert result["predicted_kex"] == negotiated
    assert result["kex_algorithms"] == server_list
    # The exact algorithm per version, so that a change in an image shows.
    assert negotiated == expected
    assert result["predicted_kex_class"] == expected_class
    assert result["host_key_algorithms"]
    # PRB-R22: each host key algorithm has a class. These servers are older than
    # OpenSSH 10.6, so every host key is a classical signature.
    assert len(result["host_key_classes"]) == len(result["host_key_algorithms"])
    assert set(result["host_key_classes"]) == {"classical"}
    assert result["host_key_pq_offered"] is False


def test_the_client_list_in_the_data_file_is_the_real_default(
    harness: Harness, servers: dict[str, Container]
) -> None:
    """profiles.toml holds the default list of OpenSSH 10.3. `ssh -G` prints the real one."""
    from pqtk_harness.harness import docker

    out = docker("run", "--rm", "--entrypoint", "ssh", pinned(CLIENT), "-G", "x").stdout
    line = next(x for x in out.splitlines() if x.startswith("kexalgorithms "))
    real = line.split(" ", 1)[1].split(",")
    # Each server has every algorithm of some prefix of the client list, so the
    # prediction order is under test here: the first real default must win.
    assert real[0] == "mlkem768x25519-sha256"
    import tomllib

    from pqtk_harness.versions import REPO_ROOT

    data = tomllib.loads((REPO_ROOT / "profiles.toml").read_text())
    assert data["ssh"]["client_kex"] == real
    version = docker("run", "--rm", "--entrypoint", "ssh", pinned(CLIENT), "-V").stdout
    assert version.startswith("OpenSSH_10.3")


def test_ssh_text_output(harness: Harness, servers: dict[str, Container]) -> None:
    run = harness.probe("ssh", f"ssh8:{PORT}")
    assert run.exit_code == 0
    assert "predicted_kex: curve25519-sha256 (classical), for the client OpenSSH 10.3" in run.stdout


def test_a_port_that_is_not_ssh_gives_exit_2(
    harness: Harness, servers: dict[str, Container]
) -> None:
    web = harness.start(pinned("NGINX_IMAGE"), "web", certs=False)
    assert web.running()
    deadline = time.monotonic() + 30
    while harness.curl("http://web:80/").status != 200:
        assert time.monotonic() < deadline
        time.sleep(0.3)
    run = harness.probe("ssh", "web:80", "--json", "--timeout", "3")
    assert run.exit_code == 2
    result = run.json
    assert result["ok"] is False
    assert result["predicted_kex"] is None
    assert result["error"]
    closed = harness.probe("ssh", "ssh8:9", "--json", "--timeout", "3")
    assert closed.exit_code == 2


# -- PRB-R22: a server with a PQ host key type (OpenSSH 10.6 or later) --------

PQ_HOST_KEY = "ssh-mldsa44-ed25519"


@pytest.fixture(scope="module")
def pq_server(harness: Harness, probe_image: str) -> Iterator[Container]:
    """An OpenSSH server from Alpine edge, with the host keys of `ssh-keygen -A`."""
    context = REPO_ROOT / "tools" / "openssh-pq"
    docker(
        "build", "-q", "-f", str(context / "Dockerfile"),
        "--build-arg", f"ALPINE_EDGE_IMAGE={pinned('ALPINE_EDGE_IMAGE')}",
        "-t", names.OPENSSH_PQ_IMAGE, str(context),
        timeout=600,
    )  # fmt: skip
    server = harness.start(names.OPENSSH_PQ_IMAGE, "sshpq", certs=False)
    deadline = time.monotonic() + 60
    while harness.probe("ssh", f"sshpq:{PORT}", "--timeout", "2").exit_code != 0:
        assert time.monotonic() < deadline, f"no SSH listener at sshpq:{PORT}"
        time.sleep(0.5)
    yield server


def host_key_of_a_real_client(harness: Harness, *options: str) -> str:
    """The host key algorithm that a real OpenSSH client of the same image uses."""
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", harness.network, "--entrypoint", "ssh",
         names.OPENSSH_PQ_IMAGE, "-vv", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", *options, "-p", str(PORT), "nobody@sshpq", "true"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )  # fmt: skip
    found = re.search(r"^debug1: kex: host key algorithm: (\S+)", result.stderr, re.MULTILINE)
    assert found, result.stderr
    return found.group(1)


def test_the_probe_gives_the_pq_host_key_type_the_class_hybrid(
    harness: Harness, pq_server: Container
) -> None:
    run = harness.probe("ssh", f"sshpq:{PORT}", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    version = re.fullmatch(r"SSH-2\.0-OpenSSH_(\d+)\.(\d+).*", result["server_version"])
    assert version and (int(version.group(1)), int(version.group(2))) >= (10, 6), result
    classes = dict(zip(result["host_key_algorithms"], result["host_key_classes"], strict=True))
    assert classes[PQ_HOST_KEY] == "hybrid"
    assert "unknown" not in classes.values(), classes
    assert "classical" in classes.values()
    assert result["host_key_pq_offered"] is True
    text = harness.probe("ssh", f"sshpq:{PORT}").stdout
    assert "host_key_pq_offered: true" in text


def test_a_real_client_completes_the_key_exchange_with_the_pq_host_key(
    harness: Harness, pq_server: Container
) -> None:
    """The proof that the type works: a real key exchange signed with that host key."""
    wanted = host_key_of_a_real_client(harness, "-o", f"HostKeyAlgorithms={PQ_HOST_KEY}")
    assert wanted == PQ_HOST_KEY


def test_a_default_client_prefers_a_classical_host_key(
    harness: Harness, pq_server: Container
) -> None:
    """A fact for spec 07: the PQ type is last in the default list of OpenSSH 10.6.
    When this test fails, the default changed upstream: update spec 07 and section 4.5."""
    assert host_key_of_a_real_client(harness) != PQ_HOST_KEY
