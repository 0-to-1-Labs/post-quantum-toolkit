"""Spec 08, Part 1 (plan pki-part-1.md, task P1.5): each proxy as a TLS client.

The backend hop with `PQTK_BACKEND_TLS=verify` against a `pqtk-nginx` backend that
serves each chain (IMG-R39, PKI-R14). The proof is the access log of the backend.
With PQTK_WRITE_PKI_MATRIX=1 the results go into `pki-matrix.toml` as client rows.
"""

from __future__ import annotations

import datetime
import os
import re
import time
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness, pki_matrix
from pqtk_harness.harness import PKI_CHAINS
from pqtk_harness.images import IMAGES, NGINX, ImageSpec
from pqtk_harness.pki_matrix import Entry

PORT = 8443
HYBRID = "X25519MLKEM768"
STATUS = re.compile(r"self-test PASS: (?P<version>[^,]+), (?P<lib>.+?), profile ")
# Go and BoringSSL cannot verify an SLH-DSA signature (00-context.md section 4.6).
# When one of these cells passes, upstream changed: update the docs and the specs.
CANNOT_VERIFY = {("caddy", "slhdsa-root"), ("envoy", "slhdsa-root")}
# What the proxy or its answer says when the hop fails.
FAILURE_TEXT = {
    "caddy": "x509: certificate signed by unknown authority",
    "envoy": "upstream connect error or disconnect/reset before headers",
}
CELLS = [(spec, chain) for spec in IMAGES for chain in PKI_CHAINS]


def cell_id(cell: tuple[ImageSpec, str]) -> str:
    return f"{cell[0].id}:{cell[1]}"


@pytest.fixture(scope="module")
def results() -> Iterator[list[Entry]]:
    found: list[Entry] = []
    yield found
    if os.environ.get(pki_matrix.WRITE_ENV) == "1" and found:
        pki_matrix.write(found)


@pytest.fixture(scope="module")
def backends(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> Iterator[dict[str, Container]]:
    """One `pqtk-nginx` per chain. Its access log shows each connection of a proxy."""
    started = {}
    for chain in PKI_CHAINS:
        host = f"hopb-{chain}"
        harness.make_pki(host, chain, host)
        env = {
            "PQTK_BACKEND": "backend:80",
            "PQTK_SERVICE": host,
            "PQTK_CERT": f"/certs/{host}.crt",
            "PQTK_KEY": f"/certs/{host}.key",
        }
        started[chain] = harness.start_proxy(build_image(NGINX), host, env)
    yield started


@pytest.mark.parametrize("cell", CELLS, ids=cell_id)
def test_the_backend_hop_with_each_certificate_chain(
    harness: Harness,
    build_image: Callable[[ImageSpec], str],
    backends: dict[str, Container],
    results: list[Entry],
    cell: tuple[ImageSpec, str],
) -> None:
    spec, chain = cell
    target = f"hopb-{chain}"
    host = f"hop-{spec.id}-{chain}"
    env = {
        "PQTK_BACKEND": f"{target}:{PORT}",
        "PQTK_BACKEND_TLS": "verify",
        "PQTK_BACKEND_CA": f"/certs/{target}-root.crt",
    }
    proxy = harness.start_proxy(build_image(spec), host, env)
    status = STATUS.search(proxy.stderr())
    assert status, proxy.stderr()
    path = f"/pkihop-{spec.id}-{chain}"
    response = harness.curl(f"https://{host}:{PORT}{path}")
    expect_pass = (spec.proxy, chain) not in CANNOT_VERIFY
    error = ""
    if expect_pass:
        assert response.status == 404, response  # the answer of the last backend
        entry = backends[chain].log_line_for(path)
        assert entry["tls_group"] == HYBRID
        assert entry["tls_version"] == "TLSv1.3"
    else:
        assert response.status in (502, 503), response
        time.sleep(1)
        assert all(line.get("path") != path for line in backends[chain].access_log())
        error = FAILURE_TEXT[spec.proxy]
        assert error in proxy.stderr() + response.body
    results.append(
        Entry(
            role="client",
            name=f"{spec.name} (backend hop)",
            version=status["version"].removeprefix("nginx/"),
            tls_lib=status["lib"],
            chain=chain,
            result="pass" if expect_pass else "fail",
            error=error,
            tested=datetime.datetime.now(tz=datetime.UTC).date(),
        )
    )


def test_envoy_offers_ml_dsa_and_no_sha1_to_a_backend(
    harness: Harness, build_image: Callable[[ImageSpec], str], backends: dict[str, Container]
) -> None:
    """IMG-R39: the rendered config holds the list of profiles.toml."""
    from pqtk_harness.images import ENVOY

    env = {"PQTK_BACKEND": f"hopb-mldsa:{PORT}", "PQTK_BACKEND_TLS": "on"}
    proxy = harness.start_proxy(build_image(ENVOY), "hop-envoy-list", env)
    rendered = proxy.exec("cat", "/tmp/pqtk/envoy.yaml").stdout  # noqa: S108
    line = next(x for x in rendered.splitlines() if "signature_algorithms:" in x)
    assert line.strip().startswith("signature_algorithms: [mldsa65, mldsa87, mldsa44, ecdsa_")
    assert "sha1" not in line
