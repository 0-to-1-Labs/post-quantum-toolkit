"""Spec 05: each client version against `pqtk-nginx` under each profile (CMP-R1, CMP-R4).

The negotiated group is from the access log of the server, found by the request path.
The exit code of the client is a cross-check. A result that differs from
`compat-matrix.toml` fails the test: a person then reads the cause and writes the file
again with `PQTK_WRITE_COMPAT_MATRIX=1`.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from pqtk_harness import Container, Harness, compat, compat_run, names
from pqtk_harness.compat import Client, Row, Version
from pqtk_harness.images import NGINX, ImageSpec
from pqtk_harness.versions import REPO_ROOT, pinned

CLIENTS = compat.clients()
# CMP-R15. A run with no setting tests one client version per TLS library, as a guard for
# the harness and the client programs. `PQTK_COMPAT_FULL=1` tests each client version;
# the weekly job sets it, because the complete matrix needs many large images.
FULL = os.environ.get(compat.FULL_ENV) == "1"
CELLS = [
    (client, version)
    for client in CLIENTS
    for version in client.versions
    if FULL or (client.directory, version.label) in compat.GUARD
]
WRITE = os.environ.get(compat.WRITE_ENV) == "1"


@pytest.fixture(scope="module")
def results() -> Iterator[list[Row]]:
    found: list[Row] = []
    yield found
    if WRITE and found:
        compat.write(found)
        compat.update_docs()


@pytest.fixture(scope="module")
def servers(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> Iterator[dict[str, Container]]:
    yield compat_run.start_servers(harness, build_image(NGINX))


@pytest.fixture(scope="module")
def tcp_servers(
    harness: Harness, build_image: Callable[[ImageSpec], str]
) -> Callable[[], dict[str, Container]]:
    """The stage `tcp-postgres`, started only when a client needs it: a PostgreSQL server
    with no TLS, and one `pqtk-nginx` in the tcp mode per profile in front of it."""
    started: dict[str, Container] = {}

    def start() -> dict[str, Container]:
        if not started:
            harness.start(
                pinned("POSTGRES_18_IMAGE"), "pgbackend", certs=False,
                env={"POSTGRES_HOST_AUTH_METHOD": "trust"},
            )  # fmt: skip
            for profile in compat.PROFILES:
                host = f"compat-tcp-{profile}"
                harness.make_pki(host, "classical", host)
                env = {
                    "PQTK_BACKEND": "pgbackend:5432",
                    "PQTK_MODE": "tcp",
                    # libpq with `sslnegotiation=direct` needs this ALPN protocol (IMG-R44).
                    "PQTK_ALPN": "postgresql",
                    "PQTK_SERVICE": host,
                    "PQTK_PROFILE": profile,
                    "PQTK_CERT": f"/certs/{host}.crt",
                    "PQTK_KEY": f"/certs/{host}.key",
                }
                started[profile] = harness.start_proxy(build_image(NGINX), host, env)
            time.sleep(5)  # PostgreSQL makes its database at the first start.
        return started

    return start


@pytest.fixture(scope="module")
def client_image() -> Callable[[Client, Version], str]:
    """Build the image of one client version on demand, once per module."""
    built: dict[tuple[str, str], str] = {}

    def build(client: Client, version: Version) -> str:
        key = (client.directory, version.label)
        if key not in built:
            built[key] = compat_run.build_client(client, version)
        return built[key]

    return build


@pytest.mark.parametrize("cell", CELLS, ids=lambda cell: f"{cell[0].directory}:{cell[1].label}")
def test_each_client_version_under_each_profile(
    harness: Harness,
    servers: dict[str, Container],
    tcp_servers: Callable[[], dict[str, Container]],
    client_image: Callable[[Client, Version], str],
    results: list[Row],
    cell: tuple[Client, Version],
) -> None:
    client, version = cell
    if client.blocked:
        pytest.skip(client.blocked)
    if client.stage != "http":
        servers = tcp_servers()
    image = client_image(client, version)
    known = {row.key: row for row in compat.load()}
    runs = [(profile, False) for profile in compat.PROFILES]
    if client.pq_setting:
        runs += [(profile, True) for profile in compat.PROFILES]
    differences = []
    for profile, pq in runs:
        row, output = compat_run.request(
            harness, servers[profile], image, client, version, profile, pq
        )
        results.append(row)
        before = known.get(row.key)
        if before is None:
            differences.append(f"{row.key}: no row in the matrix file; now {row.outcome}")
        elif before.outcome != row.outcome:
            differences.append(f"{row.key}: the file says {before.outcome}, now {row.outcome}\n"
                               f"{output}")  # fmt: skip
    # The control: each client passes under `compat`, which has a classical group. A client
    # that fails there has another problem than the key exchange, and its rows say nothing.
    control = next(row for row in results[-len(runs) :] if row.profile == "compat" and not row.pq)
    assert control.result == "pass", f"{client.directory} fails under compat: {control.error}"
    assert WRITE or not differences, (
        "The result differs from compat-matrix.toml. Read the cause, then write the file again "
        f"with {compat.WRITE_ENV}=1.\n" + "\n".join(differences)
    )


def run_command(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["uv", "run", "pqtk-compat", *args], cwd=REPO_ROOT, capture_output=True, text=True,
        timeout=1800, check=False,
    )  # fmt: skip


def test_the_command_tests_your_client_image(
    client_image: Callable[[Client, Version], str],
) -> None:
    """CMP-R12: an image that follows the rules of `clients/README.md`, under each profile."""
    curl = next(client for client in CLIENTS if client.directory == "curl-openssl")
    old = client_image(curl, next(v for v in curl.versions if v.label == "Debian 12"))
    run = run_command("client-image", old)
    assert run.returncode == 0, run.stdout + run.stderr
    lines = run.stdout.splitlines()
    assert lines[0].startswith("compat ") and lines[0].endswith(": secp384r1")
    assert lines[1].startswith("pq-required ") and "fails: " in lines[1]
    # An image that does not follow the rules gets a reason, and the exit code 2.
    bad = run_command("client-image", names.PROBE_IMAGE, "--profile", "compat")
    assert bad.returncode == 2
    assert "printed no `client: ...; tls: ...` line" in bad.stderr


def test_the_command_tests_your_endpoint(
    harness: Harness, servers: dict[str, Container], tmp_path: Path
) -> None:
    """CMP-R11: the clients of the repository against an endpoint that is not a harness
    server for the command. Its result is the report of the client only."""
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text(harness.toolbox("cat compat-pq-required-root.crt").stdout)
    run = run_command(
        "endpoint", "https://compat-pq-required:8443", "--ca-file", str(ca_file),
        "--docker-network", harness.network, "--client", "curl-openssl",
    )  # fmt: skip
    assert run.returncode == 0, run.stdout + run.stderr
    lines = [line for line in run.stdout.splitlines() if line.startswith("curl ")]
    assert len(lines) == 3
    assert sum(": pass" in line for line in lines) == 1  # only the client with OpenSSL 3.5
    assert all("(/pqtk-compat-" in line for line in lines)
    # The request of the client that passed is in the server log, with its group.
    path = next(line for line in lines if ": pass" in line).split("(")[-1].rstrip(")")
    logged = compat_run.log_line(servers["pq-required"], path)
    assert logged and logged["tls_group"] == "X25519MLKEM768"
    assert run_command("endpoint", "https://x", "--ca-file", "/no/file").returncode == 2
