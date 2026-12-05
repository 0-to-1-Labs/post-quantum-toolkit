"""Spec 08, Part 1 (plan pki-part-1.md, tasks P1.2 and P1.3): the test chains and the
chain fields of the probe (PRB-R23).

Each chain has a root, an issuing CA, and a leaf. The server is `openssl s_server`,
so these tests show what the clients do; the proxy images come in task P1.4.
Two independent clients read each chain: the probe (rustls) and `openssl s_client`.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import PKI_CHAINS

PORT = 4433
HYBRID = "X25519MLKEM768"
# chain -> (leaf signature, issuing CA signature, the class of the chain)
EXPECTED = {
    "classical": ("ecdsa-with-SHA384", "ecdsa-with-SHA384", "classical"),
    "mldsa": ("ML-DSA-65", "ML-DSA-87", "pq"),
    "slhdsa-root": ("ML-DSA-65", "SLH-DSA-SHA2-256s", "pq"),
}
KINDS = list(PKI_CHAINS)


def host_of(kind: str) -> str:
    return f"pki-{kind}"


@pytest.fixture(scope="module")
def servers(harness: Harness) -> Iterator[dict[str, Container]]:
    started = {}
    for kind in KINDS:
        harness.make_pki(host_of(kind), kind, host_of(kind))
        # `-cert` sends the first certificate of the file; `-cert_chain` adds the issuing CA.
        chain = ["-cert_chain", f"/certs/{host_of(kind)}-ca.crt"]
        started[kind] = harness.openssl_server(
            host_of(kind), None, PORT, cert=host_of(kind), extra=["-tls1_3", *chain]
        )
    yield started


def test_the_table_of_this_file_covers_each_chain() -> None:
    assert set(EXPECTED) == set(PKI_CHAINS)


@pytest.mark.parametrize("kind", KINDS)
def test_openssl_verifies_each_chain_and_refuses_another_root(
    harness: Harness, servers: dict[str, Container], kind: str
) -> None:
    assert harness.openssl_verify(host_of(kind))
    other = next(k for k in KINDS if k != kind)
    assert not harness.openssl_verify(host_of(kind), root=host_of(other))


@pytest.mark.parametrize("kind", KINDS)
def test_the_probe_reports_each_certificate_of_the_chain(
    harness: Harness, servers: dict[str, Container], kind: str
) -> None:
    """PRB-R23. The server sends the leaf and the issuing CA certificate."""
    leaf_signature, ca_signature, chain_class = EXPECTED[kind]
    run = harness.probe("tls", f"{host_of(kind)}:{PORT}", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    assert result["negotiated_group"] == HYBRID
    chain = result["cert_chain"]
    assert [cert["signature_algorithm"] for cert in chain] == [leaf_signature, ca_signature]
    assert {cert["signature_class"] for cert in chain} == {chain_class}
    assert result["cert_chain_signature_class"] == chain_class
    # The first entry is the leaf: it equals the leaf fields.
    assert chain[0]["signature_algorithm"] == result["cert_signature_algorithm"]
    assert chain[0]["key_algorithm"] == result["cert_key_algorithm"]
    text = harness.probe("tls", f"{host_of(kind)}:{PORT}").stdout
    assert f"cert_chain[1]: signature {ca_signature} ({chain_class})" in text
    assert f"cert_chain_signature_class: {chain_class}" in text


@pytest.mark.parametrize("kind", KINDS)
def test_an_openssl_client_completes_a_verified_handshake_with_each_chain(
    harness: Harness, servers: dict[str, Container], kind: str
) -> None:
    """The fact for spec 08: OpenSSL 3.5 verifies an ML-DSA chain and a chain under an
    SLH-DSA root in a TLS 1.3 handshake. With another root the handshake fails."""
    good = harness.openssl_verified_client(host_of(kind), PORT, host_of(kind))
    assert good.ok, good.raw
    assert good.negotiated_group == HYBRID
    other = next(k for k in KINDS if k != kind)
    assert not harness.openssl_verified_client(host_of(kind), PORT, host_of(other)).ok


@pytest.mark.parametrize("kind", ["classical", "mldsa"])
def test_the_probe_verifies_a_classical_and_an_ml_dsa_chain(
    harness: Harness, servers: dict[str, Container], kind: str
) -> None:
    root = f"/certs/{host_of(kind)}-root.crt"
    args = ["tls", f"{host_of(kind)}:{PORT}", "--json", "--verify-cert", "--ca-file"]
    run = harness.probe(*args, root, certs=True)
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["ok"] is True
    other = next(k for k in KINDS if k != kind)
    wrong = harness.probe(*args, f"/certs/{host_of(other)}-root.crt", certs=True)
    assert wrong.json["ok"] is False


def test_the_probe_cannot_verify_a_chain_under_an_slh_dsa_root(
    harness: Harness, servers: dict[str, Container]
) -> None:
    """Upstream gap UG-13: rustls has no SLH-DSA verification. When this test fails,
    rustls can verify the chain: update UG-13, spec 08, and section 4.6 of the context."""
    kind = "slhdsa-root"
    run = harness.probe(
        "tls", f"{host_of(kind)}:{PORT}", "--json",
        "--verify-cert", "--ca-file", f"/certs/{host_of(kind)}-root.crt",
        certs=True,
    )  # fmt: skip
    result = run.json
    assert result["ok"] is False
    assert "UnsupportedSignatureAlgorithm" in result["error"]
    # With no validation the probe still reads the chain.
    plain = harness.probe("tls", f"{host_of(kind)}:{PORT}", "--json").json
    assert plain["ok"] is True
    assert plain["cert_chain"][1]["signature_algorithm"] == "SLH-DSA-SHA2-256s"
