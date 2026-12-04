"""M2.11: `--verify-cert`, `--ca-file`, and `--sni`.

rustls and webpki do the validation. Each test has a pass case and a fail case
for the same server, so a verdict does not rest on one outcome.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import CERT_DIR

PORT = 4433
NAME = "site.test"
CA = f"{CERT_DIR}/chain-ca.crt"


@pytest.fixture(scope="module")
def servers(harness: Harness, probe_image: str) -> Iterator[dict[str, Container]]:
    harness.make_chain("chain", NAME)
    yield {
        # A self-signed certificate.
        "selfsigned": harness.openssl_server("selfsigned", "X25519MLKEM768", PORT),
        # A leaf for `site.test`, signed by the test CA. The server alias is another name.
        "chained": harness.openssl_server("chained", "X25519MLKEM768", PORT, cert="chain"),
        # The same leaf under its own name.
        NAME: harness.openssl_server(NAME, "X25519MLKEM768", PORT, cert="chain"),
    }


def test_a_self_signed_certificate_passes_without_verify_cert(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("tls", f"selfsigned:{PORT}", "--json")
    assert run.exit_code == 0
    assert run.json["negotiated_group"] == "X25519MLKEM768"


def test_a_self_signed_certificate_fails_with_verify_cert(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe(
        "tls", f"selfsigned:{PORT}", "--json", "--verify-cert", "--ca-file", CA, certs=True
    )
    assert run.exit_code == 2
    result = run.json
    assert result["ok"] is False
    assert result["negotiated_group"] is None
    assert "certificate" in result["error"].lower()


def test_verify_cert_passes_a_valid_chain_and_name(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("tls", f"{NAME}:{PORT}", "--json", "--verify-cert", "--ca-file", CA,
                        certs=True)  # fmt: skip
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["negotiated_group"] == "X25519MLKEM768"


def test_verify_cert_fails_a_wrong_name_and_sni_sets_the_name(
    harness: Harness, servers: dict[str, Container]
) -> None:
    # The host name `chained` is not in the certificate.
    wrong = harness.probe("tls", f"chained:{PORT}", "--json", "--verify-cert", "--ca-file", CA,
                          certs=True)  # fmt: skip
    assert wrong.exit_code == 2
    assert "certificate" in wrong.json["error"].lower()
    # `--sni` gives the name to send and to check.
    right = harness.probe("tls", f"chained:{PORT}", "--json", "--verify-cert", "--ca-file", CA,
                          "--sni", NAME, certs=True)  # fmt: skip
    assert right.exit_code == 0, right.stdout + right.stderr
    assert right.json["negotiated_group"] == "X25519MLKEM768"
    # The target in the result stays the address that the probe connected to.
    assert right.json["target"] == f"chained:{PORT}"


def test_verify_cert_with_no_trust_roots_is_an_error_not_a_pass(
    harness: Harness, servers: dict[str, Container]
) -> None:
    # The probe image is empty: it has no system trust roots.
    run = harness.probe("tls", f"{NAME}:{PORT}", "--json", "--verify-cert")
    assert run.exit_code == 2
    assert "no trust roots" in run.json["error"]
    missing = harness.probe("tls", f"{NAME}:{PORT}", "--json", "--verify-cert",
                            "--ca-file", "/no/such/file.pem")  # fmt: skip
    assert missing.exit_code == 2
    assert "CA file" in missing.json["error"]


def test_check_takes_verify_cert(harness: Harness, servers: dict[str, Container]) -> None:
    good = harness.probe("check", f"{NAME}:{PORT}", "--profile", "pq-required", "--json",
                         "--verify-cert", "--ca-file", CA, certs=True)  # fmt: skip
    assert good.exit_code == 0, good.stdout + good.stderr
    bad = harness.probe("check", f"selfsigned:{PORT}", "--profile", "pq-required", "--json",
                        "--verify-cert", "--ca-file", CA, certs=True)  # fmt: skip
    assert bad.exit_code == 2
    assert bad.json["pass"] is False


def test_a_bad_sni_value_is_a_usage_error(harness: Harness, servers: dict[str, Container]) -> None:
    run = harness.probe("tls", f"selfsigned:{PORT}", "--json", "--sni", "not a name")
    assert run.exit_code == 64
    assert "--sni" in run.stderr
