"""M2.5: `pqtk-probe check` for the three profiles.

Covers PRB-R6 (`pq-required` fails when a classical-only handshake succeeds),
PRB-R7, PRB-R14 (`cnsa` never passes on a group that the probe cannot offer),
PRB-R16 (`not_tested`), and PRB-R20 (`cnsa` fails on a group outside the profile).
The servers are `openssl s_server` (OpenSSL 3.5). `openssl s_client` confirms
each server fact that a verdict rests on.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import STRICT_CIPHERSUITES

PORT = 4433

SERVERS = {
    "hybrid-only": "X25519MLKEM768",
    "classical-only": "secp384r1",
    "mixed": "X25519MLKEM768/secp384r1",
    "pq-required": "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024",
    "cnsa": "SecP384r1MLKEM1024:MLKEM1024",
    "mlkem1024": "MLKEM1024",
    "p384mlkem1024": "SecP384r1MLKEM1024",
    "cnsa-and-768": "MLKEM1024:X25519MLKEM768",
    "cnsa-and-classical": "MLKEM1024/secp384r1",
}

# The servers that the cnsa tests use for a verdict on groups.
CNSA_CIPHERS = {"cnsa", "mlkem1024", "p384mlkem1024", "cnsa-and-768", "cnsa-and-classical"}

CLASSICAL = "X25519:secp256r1:secp384r1"
# The classical groups in profiles.toml that the probe cannot offer.
CLASSICAL_NOT_TESTED = {"secp521r1", "X448", "ffdhe2048", "ffdhe3072", "ffdhe4096",
                        "ffdhe6144", "ffdhe8192"}  # fmt: skip


@pytest.fixture(scope="module")
def servers(harness: Harness, probe_image: str) -> Iterator[dict[str, Container]]:
    started = {}
    for alias, groups in SERVERS.items():
        # The cnsa profile holds AES-256-GCM only. The other servers also take ChaCha20-Poly1305.
        suites = "TLS_AES_256_GCM_SHA384" if alias in CNSA_CIPHERS else STRICT_CIPHERSUITES
        started[alias] = harness.openssl_server(alias, groups, PORT, ciphersuites=suites)
    yield started


def check(harness: Harness, server: str, profile: str) -> tuple[int, dict[str, Any]]:
    run = harness.probe(
        "check", f"{server}:{PORT}", "--profile", profile, "--json", "--timeout", "5"
    )
    assert run.exit_code in (0, 1, 2), run.stdout + run.stderr
    result = run.json
    assert result["profile"] == profile
    # PRB-R16: every result has the list.
    assert isinstance(result["not_tested"], list)
    assert (run.exit_code == 0) == result["pass"]
    return run.exit_code, result


def modes(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {h["mode"]: h for h in result["handshakes"]}


# -- compat ---------------------------------------------------------------


def test_compat_passes_and_lists_what_it_did_not_test(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "mixed", "compat")
    assert code == 0, result
    assert set(result["not_tested"]) == CLASSICAL_NOT_TESTED
    # compat permits classical clients: the check makes no classical-only handshake.
    assert "classical-only" not in modes(result)
    assert list(modes(result)) == ["default", "aes128-tls13", "aes128-tls12"]


def test_compat_fails_a_classical_server(harness: Harness, servers: dict[str, Container]) -> None:
    code, result = check(harness, "classical-only", "compat")
    assert code == 1
    assert any("classical group secp384r1" in f for f in result["failures"])


def test_compat_fails_a_server_that_refuses_every_group_of_the_probe(
    harness: Harness, servers: dict[str, Container]
) -> None:
    # The alert is proof that the server refused. It is a policy failure, not a connection error.
    code, result = check(harness, "p384mlkem1024", "compat")
    assert code == 1, result
    assert result["handshakes"][0]["alert"] == "HandshakeFailure"
    assert any("refused" in f for f in result["failures"])


# -- pq-required ----------------------------------------------------------


@pytest.mark.parametrize("server", ["hybrid-only", "pq-required"])
def test_pq_required_passes_when_the_server_refuses_classical_clients(
    harness: Harness, servers: dict[str, Container], server: str
) -> None:
    code, result = check(harness, server, "pq-required")
    assert code == 0, result
    assert result["failures"] == []
    by_mode = modes(result)
    assert by_mode["default"]["negotiated_group"] == "X25519MLKEM768"
    assert by_mode["default"]["tls_version"] == "1.3"
    refused = by_mode["classical-only"]
    assert refused["ok"] is False
    assert refused["alert"] == "HandshakeFailure"
    assert refused["offered_groups"] == CLASSICAL.split(":")
    assert set(result["not_tested"]) == CLASSICAL_NOT_TESTED | {"SecP384r1MLKEM1024"}
    # The independent client is refused also, in TLS 1.3 and in TLS 1.2.
    assert harness.openssl_client(server, PORT, groups=CLASSICAL).negotiated_group is None
    assert harness.openssl_client(server, PORT, groups=CLASSICAL, tls12=True).ok is False


def test_pq_required_fails_when_a_classical_only_handshake_succeeds(
    harness: Harness, servers: dict[str, Container]
) -> None:
    """PRB-R6. A modern client gets the hybrid group, and the check still fails."""
    code, result = check(harness, "mixed", "pq-required")
    assert code == 1, result
    by_mode = modes(result)
    assert by_mode["default"]["negotiated_group"] == "X25519MLKEM768"
    assert by_mode["classical-only"]["negotiated_group"] == "secp384r1"
    assert len(result["failures"]) == 1
    assert "classical-only" in result["failures"][0]
    assert "secp384r1" in result["failures"][0]
    assert harness.openssl_client("mixed", PORT, groups=CLASSICAL).negotiated_group == "secp384r1"


def test_pq_required_fails_a_classical_server(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "classical-only", "pq-required")
    assert code == 1
    assert len(result["failures"]) == 2  # the default handshake and the classical-only handshake


# -- cnsa -----------------------------------------------------------------


@pytest.mark.parametrize("server", ["mlkem1024", "cnsa"])
def test_cnsa_passes_on_mlkem1024_and_says_what_it_did_not_test(
    harness: Harness, servers: dict[str, Container], server: str
) -> None:
    """PRB-R14: the pass rests on MLKEM1024 only. SecP384r1MLKEM1024 is not tested."""
    code, result = check(harness, server, "cnsa")
    assert code == 0, result
    by_mode = modes(result)
    main = by_mode["profile-groups"]
    assert main["offered_groups"] == ["MLKEM1024"]
    assert main["negotiated_group"] == "MLKEM1024"
    assert main["group_class"] == "pq"
    assert by_mode["classical-only"]["alert"] == "HandshakeFailure"
    assert by_mode["outside-profile"]["alert"] == "HandshakeFailure"
    assert by_mode["outside-profile"]["offered_groups"] == [
        "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768",
    ]  # fmt: skip
    assert "SecP384r1MLKEM1024" in result["not_tested"]
    assert set(result["not_tested"]) == CLASSICAL_NOT_TESTED | {"SecP384r1MLKEM1024"}
    # A pass makes no compliance claim, and the result says so.
    assert "not a CNSA 2.0 compliance claim" in result["note"]
    text = harness.probe("check", f"{server}:{PORT}", "--profile", "cnsa")
    assert "note: " in text.stdout
    assert harness.openssl_client(server, PORT, groups="MLKEM1024").negotiated_group == "MLKEM1024"


def test_cnsa_never_passes_on_a_group_that_the_probe_cannot_offer(
    harness: Harness, servers: dict[str, Container]
) -> None:
    """PRB-R14: the server has SecP384r1MLKEM1024 only. The probe cannot prove it."""
    # The server works: OpenSSL negotiates the group.
    second = harness.openssl_client("p384mlkem1024", PORT, groups="SecP384r1MLKEM1024")
    assert second.negotiated_group == "SecP384r1MLKEM1024"
    code, result = check(harness, "p384mlkem1024", "cnsa")
    assert code == 1, result
    assert result["pass"] is False
    assert "SecP384r1MLKEM1024" in result["not_tested"]
    assert any("SecP384r1MLKEM1024" in f and "cannot offer" in f for f in result["failures"])
    text = harness.probe("check", f"p384mlkem1024:{PORT}", "--profile", "cnsa")
    assert text.exit_code == 1
    assert "not_tested:" in text.stdout
    assert "SecP384r1MLKEM1024" in text.stdout


def test_cnsa_fails_a_server_that_accepts_a_group_outside_the_profile(
    harness: Harness, servers: dict[str, Container]
) -> None:
    """PRB-R20."""
    code, result = check(harness, "cnsa-and-768", "cnsa")
    assert code == 1, result
    assert modes(result)["outside-profile"]["negotiated_group"] == "X25519MLKEM768"
    assert any("X25519MLKEM768" in f and "not in the profile" in f for f in result["failures"])
    second = harness.openssl_client("cnsa-and-768", PORT, groups="X25519MLKEM768")
    assert second.negotiated_group == "X25519MLKEM768"


def test_cnsa_fails_a_server_that_accepts_a_classical_client(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "cnsa-and-classical", "cnsa")
    assert code == 1, result
    assert modes(result)["classical-only"]["negotiated_group"] == "secp384r1"


def test_cnsa_fails_a_server_with_768_groups_only(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "hybrid-only", "cnsa")
    assert code == 1
    assert result["pass"] is False


# -- all profiles ---------------------------------------------------------


@pytest.mark.parametrize("profile", ["compat", "pq-required", "cnsa"])
def test_no_connection_gives_exit_2_and_one_handshake(
    harness: Harness, servers: dict[str, Container], profile: str
) -> None:
    run = harness.probe("check", "mixed:9", "--profile", profile, "--json", "--timeout", "3")
    assert run.exit_code == 2
    result = run.json
    assert result["pass"] is False
    assert result["failures"] == []
    assert result["error"]
    assert len(result["handshakes"]) == 1


def test_an_unknown_profile_is_a_usage_error(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("check", f"mixed:{PORT}", "--profile", "no-such-profile")
    assert run.exit_code == 64
    assert "compat" in run.stderr


def test_the_text_output_lists_not_tested(harness: Harness, servers: dict[str, Container]) -> None:
    run = harness.probe("check", f"hybrid-only:{PORT}", "--profile", "pq-required")
    assert run.exit_code == 0
    assert run.stdout.startswith("PASS")
    assert "not_tested: " in run.stdout
    assert "secp521r1" in run.stdout
