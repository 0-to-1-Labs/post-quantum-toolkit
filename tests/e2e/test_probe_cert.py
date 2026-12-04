"""M2.4: the probe reads the leaf certificate (PRB-R3).

Each server is `openssl s_server` (OpenSSL 3.5) with one self-signed certificate.
The independent reader is `openssl x509 -text` on the same certificate.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from dk_harness import Container, Harness

PORT = 4433


@dataclass(frozen=True)
class Case:
    name: str
    key_args: tuple[str, ...]
    signature_algorithm: str
    signature_class: str
    key_algorithm: str
    key_bits: int | None
    key_class: str
    # What `openssl x509 -text` prints for the key algorithm.
    openssl_key: str


CASES = [
    Case(
        "p384",
        ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-sha384"),
        "ecdsa-with-SHA384", "classical", "ECDSA P-384", 384, "classical", "id-ecPublicKey",
    ),
    Case(
        "p256",
        ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"),
        "ecdsa-with-SHA256", "classical", "ECDSA P-256", 256, "classical", "id-ecPublicKey",
    ),
    Case(
        "rsa2048", ("-newkey", "rsa:2048"),
        "sha256WithRSAEncryption", "classical", "RSA", 2048, "classical", "rsaEncryption",
    ),
    Case(
        "rsa3072", ("-newkey", "rsa:3072", "-sha384"),
        "sha384WithRSAEncryption", "classical", "RSA", 3072, "classical", "rsaEncryption",
    ),
    Case(
        "ed25519", ("-newkey", "ed25519"),
        "ED25519", "classical", "ED25519", None, "classical", "ED25519",
    ),
    Case(
        "mldsa65", ("-newkey", "mldsa65"),
        "ML-DSA-65", "pq", "ML-DSA-65", None, "pq", "ML-DSA-65",
    ),
    Case(
        "mldsa87", ("-newkey", "mldsa87"),
        "ML-DSA-87", "pq", "ML-DSA-87", None, "pq", "ML-DSA-87",
    ),
]  # fmt: skip


@pytest.fixture(scope="module")
def servers(harness: Harness, probe_image: str) -> Iterator[dict[str, Container]]:
    started = {}
    for case in CASES:
        harness.make_cert(case.name, *case.key_args)
        started[case.name] = harness.openssl_server(case.name, None, PORT, cert=case.name)
    yield started


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_the_probe_reads_the_leaf_certificate(
    harness: Harness, servers: dict[str, Container], case: Case
) -> None:
    run = harness.probe("tls", f"{case.name}:{PORT}", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    assert result["cert_signature_algorithm"] == case.signature_algorithm
    assert result["cert_signature_class"] == case.signature_class
    assert result["cert_key_algorithm"] == case.key_algorithm
    assert result["cert_key_bits"] == case.key_bits
    assert result["cert_key_class"] == case.key_class
    # The key exchange does not depend on the certificate.
    assert result["negotiated_group"] == "X25519MLKEM768"

    # The independent reader agrees.
    text = harness.cert_text(case.name)
    signature = re.search(r"Signature Algorithm: (\S+)", text)
    key = re.search(r"Public Key Algorithm: (\S+)", text)
    assert signature and signature.group(1) == case.signature_algorithm
    assert key and key.group(1) == case.openssl_key
    if case.key_bits is not None:
        bits = re.search(r"Public-Key: \((\d+) bit\)", text)
        assert bits and int(bits.group(1)) == case.key_bits


def test_the_text_output_names_the_certificate(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("tls", f"mldsa65:{PORT}")
    assert "cert_signature_algorithm: ML-DSA-65 (pq)" in run.stdout
    assert "cert_key_algorithm: ML-DSA-65 (pq)" in run.stdout
    classical = harness.probe("tls", f"p384:{PORT}")
    assert "cert_signature_algorithm: ecdsa-with-SHA384 (classical)" in classical.stdout
    assert "cert_key_algorithm: ECDSA P-384 (classical)" in classical.stdout


def test_a_failed_handshake_reports_no_certificate(harness: Harness, probe_image: str) -> None:
    result = harness.probe("tls", "192.0.2.1:443", "--json", "--timeout", "2").json
    assert result["cert_signature_algorithm"] is None
    assert result["cert_key_class"] is None
