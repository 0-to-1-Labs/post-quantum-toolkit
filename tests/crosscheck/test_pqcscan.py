"""M2.10: pqcscan as an independent cross-check.

pqcscan (pinned commit, BSD-2-Clause) lists the hybrid and PQ groups that a
server supports. It builds its own ClientHello and completes no handshake.
The probe (rustls) completes a handshake and reads the negotiated group.
Rule: each hybrid or PQ group that the probe negotiates is in pqcscan's list
for the same server.

pqcscan lists no classical group, so this check covers hybrid and PQ groups only.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.images import IMAGES, ImageSpec
from pqtk_harness.profiles import canonical_group
from pqtk_harness.versions import pinned

PORT = 4433

# alias -> (server group list, the group that the probe negotiates in pq-only mode)
SERVERS = {
    "x25519mlkem": ("X25519MLKEM768/secp384r1", "X25519MLKEM768"),
    "p256mlkem": ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
    "mlkem768": ("MLKEM768", "MLKEM768"),
    "mlkem1024": ("MLKEM1024", "MLKEM1024"),
    "cnsa": ("SecP384r1MLKEM1024:MLKEM1024", "MLKEM1024"),
    "compat-list": ("X25519MLKEM768:SecP256r1MLKEM768/secp384r1", "X25519MLKEM768"),
}


@pytest.fixture(scope="module")
def servers(
    harness: Harness, probe_image: str, pqcscan_image: str
) -> Iterator[dict[str, Container]]:
    started = {
        alias: harness.openssl_server(alias, groups, PORT) for alias, (groups, _) in SERVERS.items()
    }
    started["classical"] = harness.openssl_server("classical", "secp384r1", PORT)
    yield started


def supported(scan: dict[str, Any]) -> set[str]:
    """The groups in pqcscan's lists, by canonical name.

    pqcscan spells some groups in upper case (`SECP256R1MLKEM768`). The alias
    table of profiles.toml maps each spelling to one name; the match ignores case.
    """
    return {canonical_group(name) for name in [*scan["hybrid_algos"], *scan["pqc_algos"]]}


@pytest.mark.parametrize("alias", list(SERVERS))
def test_each_group_that_the_probe_negotiates_is_in_the_pqcscan_list(
    harness: Harness, servers: dict[str, Container], alias: str
) -> None:
    groups, expected = SERVERS[alias]
    run = harness.probe("tls", f"{alias}:{PORT}", "--mode", "pq-only", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    negotiated = run.json["negotiated_group"]
    assert negotiated == expected

    scan = harness.pqcscan(alias, PORT)
    assert scan["error"] is None
    assert scan["pqc_supported"] is True
    assert negotiated in supported(scan), scan
    # pqcscan lists no group that the server does not have.
    configured = set(groups.replace("/", ":").split(":"))
    assert supported(scan) <= configured, scan


def test_pqcscan_confirms_a_group_that_the_probe_cannot_offer(
    harness: Harness, servers: dict[str, Container]
) -> None:
    """The probe lists SecP384r1MLKEM1024 under not_tested. pqcscan sees it."""
    scan = harness.pqcscan("cnsa", PORT)
    assert "SecP384r1MLKEM1024" in supported(scan), scan
    assert "MLKEM1024" in supported(scan), scan


def test_both_tools_agree_on_a_classical_server(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("tls", f"classical:{PORT}", "--mode", "pq-only", "--json")
    assert run.exit_code == 2
    assert run.json["alert"] == "HandshakeFailure"
    scan = harness.pqcscan("classical", PORT)
    assert scan["pqc_supported"] is False
    assert supported(scan) == set()


@pytest.fixture(scope="module")
def backend(harness: Harness) -> Container:
    return harness.start(pinned("NGINX_IMAGE"), "backend", certs=False)


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_both_tools_agree_on_each_proxy_image(
    harness: Harness,
    build_image: Callable[[ImageSpec], str],
    backend: Container,
    spec: ImageSpec,
) -> None:
    host = f"proxy-{spec.id}"
    proxy = harness.start(build_image(spec), host, env={"PQTK_BACKEND": "backend:80"})
    proxy.wait_for_stderr("self-test PASS")
    result = harness.probe("tls", f"{host}:8443", "--json").json
    assert result["negotiated_group"] == "X25519MLKEM768"
    scan = harness.pqcscan(host, 8443)
    assert result["negotiated_group"] in supported(scan)
    # The default profile, pq-required, has three hybrid groups and no pure PQ
    # group. Caddy and Envoy support the first of the three only.
    expected = {"X25519MLKEM768"}
    if spec.proxy in ("nginx", "haproxy"):
        expected |= {"SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
    assert supported(scan) == expected, scan
