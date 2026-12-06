"""Spec 08, Part 1 (plan pki-part-1.md, task P1.6): the first clients of the
compatibility harness (specs/05, "The first part") against each certificate chain.

The server is `pqtk-nginx`. Its access log is the source of truth (CMP-R1): a client
passes when the log holds its request. The exit code of the client is a cross-check.
`client.toml` holds the expected result per chain, so a change in a client shows.
With PQTK_WRITE_PKI_MATRIX=1 the results go into `pki-matrix.toml` as client rows.
"""

from __future__ import annotations

import dataclasses
import datetime
import os
import re
import subprocess
import time
import tomllib
import uuid
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness, names, pki_matrix
from pqtk_harness.harness import CERT_DIR, PKI_CHAINS, docker
from pqtk_harness.images import CADDY, ENVOY, NGINX, ImageSpec
from pqtk_harness.pki_matrix import Entry
from pqtk_harness.versions import REPO_ROOT, pinned

PORT = 8443
CLIENTS_DIR = REPO_ROOT / "clients"
# The clients of the certificate tests: each one with an `[expect]` table. The other
# directories are clients of the key exchange matrix only (tests/e2e/test_compat_matrix.py).
CLIENTS = sorted(
    path.parent.name
    for path in CLIENTS_DIR.glob("*/client.toml")
    if "expect" in tomllib.loads(path.read_text())
)
CELLS = [(client, chain) for client in CLIENTS for chain in PKI_CHAINS]
LINE = re.compile(r"^client: (?P<client>.+?); tls: (?P<tls>.+)$", re.MULTILINE)
ERROR = re.compile(r"^(?:error: |curl: \(\d+\) )(?P<text>.+)$", re.MULTILINE)


def today() -> datetime.date:
    return datetime.datetime.now(tz=datetime.UTC).date()


def definition(client: str) -> dict[str, object]:
    return tomllib.loads((CLIENTS_DIR / client / "client.toml").read_text())


@pytest.fixture(scope="module")
def results() -> Iterator[list[Entry]]:
    found: list[Entry] = []
    yield found
    if os.environ.get(pki_matrix.WRITE_ENV) == "1" and found:
        pki_matrix.write(found)


@pytest.fixture(scope="module")
def servers(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> Iterator[dict[str, Container]]:
    started = {}
    for chain in PKI_CHAINS:
        host = f"cli-{chain}"
        harness.make_pki(host, chain, host)
        env = {
            "PQTK_BACKEND": "backend:80",
            "PQTK_SERVICE": host,
            "PQTK_CERT": f"/certs/{host}.crt",
            "PQTK_KEY": f"/certs/{host}.key",
        }
        started[chain] = harness.start_proxy(build_image(NGINX), host, env)
    yield started


@pytest.fixture(scope="module")
def client_image() -> Callable[[str], str]:
    """Build one client image on demand, once per module. The base is pinned by digest."""
    built: dict[str, str] = {}

    def build(client: str) -> str:
        if client not in built:
            base = str(definition(client)["base"])
            tag = f"{names.PREFIX}-client-{client}:dev"
            directory = CLIENTS_DIR / client
            docker(
                "build", "-q", "-f", str(directory / "Dockerfile"),
                "--build-arg", f"{base}={pinned(base)}", "-t", tag, str(directory),
                timeout=900,
            )  # fmt: skip
            built[client] = tag
        return built[client]

    return build


def reached(server: Container, path: str) -> bool:
    """True when the server log holds the request. The log is the source of truth."""
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if any(line.get("path") == path for line in server.access_log()):
            return True
        time.sleep(0.3)
    return False


def test_each_client_directory_has_its_three_parts() -> None:
    """CMP-R3. The list is not empty, and each client names a pinned base image."""
    assert len(CLIENTS) >= 6
    for client in CLIENTS:
        data = definition(client)
        assert (CLIENTS_DIR / client / "Dockerfile").is_file()
        assert "@sha256:" in pinned(str(data["base"]))
        assert set(data["expect"]) == set(PKI_CHAINS), client  # type: ignore[call-overload]


def run_client(
    harness: Harness,
    server: Container,
    image: str,
    client: str,
    chain: str,
    host: str,
    ca_file: str,
) -> tuple[Entry, str]:
    """Run one client against one server. Return the matrix entry and the client output."""
    request_id = f"c-{client}-{chain}-{uuid.uuid4().hex[:8]}"
    run = subprocess.run(
        ["docker", "run", "--rm", "--network", harness.network,
         "-v", f"{harness.cert_volume}:{CERT_DIR}:ro",
         "-e", f"PQTK_URL=https://{host}:{PORT}",
         "-e", f"PQTK_CA_FILE={CERT_DIR}/{ca_file}",
         "-e", f"PQTK_REQUEST_ID={request_id}",
         image],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    output = run.stdout + run.stderr
    line = LINE.search(output)
    assert line, output
    passed = reached(server, f"/{request_id}")
    # The cross-check: the client's own report agrees with the server log.
    assert (run.returncode == 0) == passed, output
    error = ""
    if not passed:
        found = ERROR.search(output)
        assert found, output
        # Keep the stable part: no request address, and no repeated cause.
        text = re.sub(r'Get "[^"]+": ', "", found["text"]).split(" / cause:")[0]
        error = text[:300]
    entry = Entry(
        role="client",
        name=str(definition(client)["name"]),
        version=line["client"],
        tls_lib=line["tls"],
        chain=chain,
        result="pass" if passed else "fail",
        error=error,
        tested=today(),
    )
    return entry, output


@pytest.mark.parametrize("cell", CELLS, ids=lambda cell: f"{cell[0]}:{cell[1]}")
def test_each_client_against_each_certificate_chain(
    harness: Harness,
    servers: dict[str, Container],
    client_image: Callable[[str], str],
    results: list[Entry],
    cell: tuple[str, str],
) -> None:
    client, chain = cell
    host = f"cli-{chain}"
    entry, output = run_client(
        harness, servers[chain], client_image(client), client, chain, host, f"{host}-root.crt"
    )
    results.append(entry)
    expected = definition(client)["expect"][chain]  # type: ignore[index]
    assert entry.result == expected, (
        f"{client} with the chain {chain}: {entry.result}, and client.toml "
        f"says {expected}. If the client changed, update client.toml and the docs.\n{output}"
    )


CROSS = "cross-signed"
CROSS_HOST = "cli-cross"
ML_ONLY_NOTE = (
    "Cross-signed: with the ML-DSA root only. With both roots the result changes from CA to CA."
)


@pytest.fixture(scope="module")
def cross_server(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> Container:
    """`pqtk-nginx` with a certificate of the reference CA in the cross-signed form
    (spec 08, Part 2; PKI-R13): an SLH-DSA-SHA2-128s root and an ML-DSA-87 root."""
    issuing = harness.reference_ca(CROSS_HOST, slh="SLH-DSA-SHA2-128s")
    env = harness.reference_leaf(issuing, CROSS_HOST) | {"PQTK_SERVICE": CROSS_HOST}
    return harness.start_proxy(build_image(NGINX), CROSS_HOST, env)


@pytest.mark.parametrize("client", CLIENTS)
def test_each_client_against_the_cross_signed_reference_ca(
    harness: Harness,
    cross_server: Container,
    client_image: Callable[[str], str],
    results: list[Entry],
    client: str,
) -> None:
    """PKI-R13 and PKI-R14. The client trusts both roots: the file `roots.crt` of the
    script. A client with `trust = "ml-dsa-root"` in its file trusts that root only."""
    expect = definition(client)["expect_reference_ca"]
    ml_only = expect.get("trust") == "ml-dsa-root"  # type: ignore[attr-defined]
    entry, output = run_client(
        harness, cross_server, client_image(client), client, CROSS, CROSS_HOST,
        f"{CROSS_HOST}-root.crt" if ml_only else f"{CROSS_HOST}-both-root.crt",
    )  # fmt: skip
    if ml_only:
        entry = dataclasses.replace(entry, note=ML_ONLY_NOTE)
    results.append(entry)
    expected = expect[CROSS]  # type: ignore[index]
    assert entry.result == expected, (
        f"{client} with the cross-signed chain: {entry.result}, and client.toml "
        f"says {expected}. If the client changed, update client.toml and the docs.\n{output}"
    )


def test_the_probe_against_the_cross_signed_reference_ca(
    harness: Harness, cross_server: Container, results: list[Entry]
) -> None:
    """The rustls client builds the path to the ML-DSA root when it trusts both roots."""
    result = harness.probe(
        "tls", f"{CROSS_HOST}:{PORT}", "--json", "--verify-cert",
        "--ca-file", f"{CERT_DIR}/{CROSS_HOST}-both-root.crt", certs=True,
    ).json  # fmt: skip
    assert result["ok"] is True, result
    results.append(
        Entry(
            role="client",
            name="pqtk-probe (rustls)",
            version=harness.probe("--version").stdout.strip(),
            tls_lib="rustls with aws-lc-rs",
            chain=CROSS,
            result="pass",
            error="",
            tested=today(),
        )
    )


@pytest.mark.parametrize("server", [CADDY, ENVOY], ids=lambda spec: spec.id)
def test_the_go_client_passes_with_an_ml_dsa_chain_from_a_server_with_no_openssl(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    client_image: Callable[[str], str],
    server: ImageSpec,
) -> None:
    """UG-14: the Go failure is between Go 1.27.4 and an OpenSSL server. Against a Go
    server and a BoringSSL server the same client completes the handshake."""
    host = f"cligo-{server.id}"
    harness.make_pki(host, "mldsa", host)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    }
    proxy = harness.start_proxy(build_image(server), host, env)
    request_id = f"cligo-{uuid.uuid4().hex[:8]}"
    run = subprocess.run(
        ["docker", "run", "--rm", "--network", harness.network,
         "-v", f"{harness.cert_volume}:{CERT_DIR}:ro",
         "-e", f"PQTK_URL=https://{host}:{PORT}",
         "-e", f"PQTK_CA_FILE={CERT_DIR}/{host}-root.crt",
         "-e", f"PQTK_REQUEST_ID={request_id}",
         client_image("go")],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert run.returncode == 0, run.stdout + run.stderr
    assert reached(proxy, f"/{request_id}")


@pytest.mark.parametrize("chain", list(PKI_CHAINS))
def test_the_probe_as_the_rustls_client(
    harness: Harness, servers: dict[str, Container], results: list[Entry], chain: str
) -> None:
    """The rustls client of the list is the probe with `--verify-cert` (UG-13 for SLH-DSA)."""
    host = f"cli-{chain}"
    run = harness.probe(
        "tls", f"{host}:{PORT}", "--json", "--verify-cert",
        "--ca-file", f"{CERT_DIR}/{host}-root.crt", certs=True,
    )  # fmt: skip
    result = run.json
    passed = bool(result["ok"])
    assert passed == (chain != "slhdsa-root"), result
    version = harness.probe("--version").stdout.strip()
    results.append(
        Entry(
            role="client",
            name="pqtk-probe (rustls)",
            version=version,
            tls_lib="rustls with aws-lc-rs",
            chain=chain,
            result="pass" if passed else "fail",
            error="" if passed else str(result["error"]).split(" {")[0][:300],
            tested=today(),
        )
    )
