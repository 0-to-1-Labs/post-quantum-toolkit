"""Spec 08, Part 1 (plan pki-part-1.md, task P1.4): the four proxy images with a PQ
certificate chain (PKI-R5), and the server rows of the compatibility matrix (PKI-R16).

Each cell is one image under one profile with one chain. Two independent clients
check it: `openssl s_client`, which trusts the root of the chain only, and the probe.
With PQTK_WRITE_PKI_MATRIX=1 the cells of the default profile write `pki-matrix.toml`.
"""

from __future__ import annotations

import datetime
import os
import re
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness, pki_matrix
from pqtk_harness.harness import PKI_CHAINS
from pqtk_harness.images import CADDY, ENVOY, IMAGES, ImageSpec
from pqtk_harness.pki_matrix import Entry

PORT = 8443
DEFAULT_PROFILE = "pq-required"
CNSA_GROUPS = "MLKEM1024:SecP384r1MLKEM1024"
# chain -> (leaf signature, issuing CA signature, the class of the chain)
EXPECTED = {
    "classical": ("ecdsa-with-SHA384", "ecdsa-with-SHA384", "classical"),
    "mldsa": ("ML-DSA-65", "ML-DSA-87", "pq"),
    "slhdsa-root": ("ML-DSA-65", "SLH-DSA-SHA2-256s", "pq"),
}
CELLS = [
    (spec, profile, chain)
    for spec in IMAGES
    for profile in spec.profiles
    for chain in PKI_CHAINS
    # The control chain runs once per image, under the default profile.
    if chain != "classical" or profile == DEFAULT_PROFILE
]
STATUS = re.compile(r"self-test PASS: (?P<version>[^,]+), (?P<lib>.+?), profile ")


def cell_id(cell: tuple[ImageSpec, str, str]) -> str:
    return f"{cell[0].id}:{cell[1]}:{cell[2]}"


@pytest.fixture(scope="module")
def results() -> Iterator[list[Entry]]:
    """The matrix entries of this run. They go into the file only on request."""
    found: list[Entry] = []
    yield found
    if os.environ.get(pki_matrix.WRITE_ENV) == "1" and found:
        pki_matrix.write(found)


def env_for(host: str, profile: str) -> dict[str, str]:
    return {
        "PQTK_BACKEND": "backend:80",
        "PQTK_PROFILE": profile,
        "PQTK_SERVICE": host,
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    }


@pytest.mark.parametrize("cell", CELLS, ids=cell_id)
def test_each_image_serves_a_pq_certificate_chain(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    results: list[Entry],
    cell: tuple[ImageSpec, str, str],
) -> None:
    """PKI-R5. The self-test passes, and a client that trusts the root only connects."""
    spec, profile, chain = cell
    leaf_signature, ca_signature, chain_class = EXPECTED[chain]
    host = f"pki-{spec.id}-{profile}-{chain}".replace("pq-required", "pqr")
    harness.make_pki(host, chain, host)
    container = harness.start_proxy(build_image(spec), host, env_for(host, profile))
    status = STATUS.search(container.stderr())
    assert status, container.stderr()

    groups = CNSA_GROUPS if profile == "cnsa" else None
    verified = harness.openssl_verified_client(host, PORT, host, groups=groups)
    assert verified.ok, verified.raw
    assert verified.tls_version == "TLSv1.3"
    # Another root of the same kind must fail: the client checks the chain.
    other = f"{host}-other"
    harness.make_pki(other, chain, host)
    assert not harness.openssl_verified_client(host, PORT, other, groups=groups).ok

    result = harness.probe("tls", f"{host}:{PORT}", "--json").json
    if profile != "cnsa":  # the probe's default offer has no group of `cnsa`
        assert result["ok"] is True, result
        sent = [cert["signature_algorithm"] for cert in result["cert_chain"]]
        assert sent == [leaf_signature, ca_signature]
        assert result["cert_chain_signature_class"] == chain_class
    # The access log names the signature algorithm of the served certificate.
    path = f"/pki-{chain}"
    curl_groups = ["--curves", "MLKEM1024"] if profile == "cnsa" else []
    # The sample backend has no such page; the request needs only to reach the log.
    assert harness.curl(f"https://{host}:{PORT}{path}", *curl_groups).status == 404
    assert container.log_line_for(path)["tls_cert_sig"] == leaf_signature

    if profile == DEFAULT_PROFILE:
        results.append(
            Entry(
                role="server",
                name=spec.name,
                version=status["version"].removeprefix("nginx/"),
                tls_lib=status["lib"],
                chain=chain,
                result="pass",
                error="",
                tested=datetime.datetime.now(tz=datetime.UTC).date(),
                note="" if chain_class == "classical" else KEY_NOTE.get(spec.proxy, ""),
            )
        )


# -- The form of the ML-DSA private key file ----------------------------------

KEY_NOTE = {
    "caddy": "Needs the seed-only form of the ML-DSA private key.",
    "envoy": "Needs the seed-only form of the ML-DSA private key.",
}
# What each proxy prints for a key file in the default form of OpenSSL (seed and expanded key).
KEY_ERROR = {
    "caddy": "ML-DSA private keys with both seed and expanded key",
    "envoy": "PRIVATE_KEY_WAS_NOT_SEED",
}


@pytest.mark.parametrize("spec", [CADDY, ENVOY], ids=lambda spec: spec.id)
def test_caddy_and_envoy_refuse_the_default_openssl_form_of_an_ml_dsa_key(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    spec: ImageSpec,
) -> None:
    """A fact for the docs. OpenSSL writes the seed and the expanded key by default.
    Go and BoringSSL read the seed-only form only. The image stops before it listens.
    When this test fails, upstream reads the default form: update the docs."""
    host = f"pkikey-{spec.id}"
    harness.make_pki(host, "mldsa", host, key_form="seed-priv")
    container = harness.start(build_image(spec), host, env=env_for(host, DEFAULT_PROFILE))
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert KEY_ERROR[spec.proxy] in stderr
    assert f"{spec.proxy} refused the config" in stderr
    assert "self-test" not in stderr


@pytest.mark.parametrize("form", ["seed-priv", "seed-only"])
def test_nginx_reads_both_forms_of_an_ml_dsa_key(
    harness: Harness, backend: Container, nginx_image: str, form: str
) -> None:
    host = f"pkikey-nginx-{form}"
    harness.make_pki(host, "mldsa", host, key_form=form)
    container = harness.start_proxy(nginx_image, host, env_for(host, DEFAULT_PROFILE))
    assert "self-test PASS" in container.stderr()
    assert harness.openssl_verified_client(host, PORT, host).ok
