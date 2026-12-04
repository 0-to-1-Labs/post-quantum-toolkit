"""M2.13: the cipher policy in `check` (PRB-R17, and the cipher part of PRB-R20).

The servers are `openssl s_server` (OpenSSL 3.5) with known cipher settings.
`openssl s_client` confirms each server fact that a verdict rests on.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import STRICT_CIPHERS, STRICT_CIPHERSUITES

PORT = 4433
GROUPS = "X25519MLKEM768/secp384r1"
AES128_13 = ("-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256")
AES128_12 = ("-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256")
CHACHA_13 = ("-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256")


@pytest.fixture(scope="module")
def servers(harness: Harness, probe_image: str) -> Iterator[dict[str, Container]]:
    start = harness.openssl_server
    yield {
        # The profile's suites only, in TLS 1.3 and TLS 1.2.
        "strict": start("strict", GROUPS, PORT),
        # The OpenSSL defaults: AES-128 is on in both versions.
        "defaults": start("defaults", GROUPS, PORT, ciphersuites=None, ciphers=None),
        # Like Caddy and Envoy: strict in TLS 1.2, no control in TLS 1.3.
        "tls13-open": start("tls13-open", GROUPS, PORT, ciphersuites=None),
        # AES-128 in TLS 1.2 only.
        "tls12-open": start("tls12-open", GROUPS, PORT, ciphers=None),
        # The server has AES-128 only: no suite of the profile.
        "aes128-only": start("aes128-only", GROUPS, PORT, ciphersuites="TLS_AES_128_GCM_SHA256",
                             extra=["-tls1_3"]),
        "cnsa": start("cnsa", "MLKEM1024", PORT, ciphersuites="TLS_AES_256_GCM_SHA384",
                      extra=["-tls1_3"]),
        "cnsa-chacha": start("cnsa-chacha", "MLKEM1024", PORT, extra=["-tls1_3"]),
        "cnsa-aes128": start("cnsa-aes128", "MLKEM1024", PORT, ciphersuites=None,
                             extra=["-tls1_3"]),
    }  # fmt: skip


def check(harness: Harness, server: str, profile: str, *flags: str) -> tuple[int, dict[str, Any]]:
    run = harness.probe(
        "check", f"{server}:{PORT}", "--profile", profile, "--json", "--timeout", "5", *flags
    )
    assert run.exit_code in (0, 1), run.stdout + run.stderr
    return run.exit_code, run.json


def modes(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {h["mode"]: h for h in result["handshakes"]}


def test_a_strict_server_passes_and_refuses_aes128(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "strict", "compat")
    assert code == 0, result
    assert result["accepts_aes128"] is False
    assert result["findings"] == []
    by_mode = modes(result)
    assert by_mode["default"]["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    # The normal handshakes offer the profile's suites only.
    assert by_mode["default"]["offered_ciphers"][:2] == STRICT_CIPHERSUITES.split(":")
    assert not any("AES_128" in c for c in by_mode["default"]["offered_ciphers"])
    for mode, offered in [
        ("aes128-tls13", ["TLS_AES_128_GCM_SHA256"]),
        ("aes128-tls12", ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                          "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]),
    ]:  # fmt: skip
        assert by_mode[mode]["ok"] is False
        assert by_mode[mode]["alert"] == "HandshakeFailure"
        assert by_mode[mode]["offered_ciphers"] == offered
    # The independent client is refused also.
    assert harness.openssl_client("strict", PORT, args=AES128_13).ok is False
    assert harness.openssl_client("strict", PORT, args=AES128_12).ok is False


def test_a_server_with_default_ciphers_fails_in_both_versions(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "defaults", "compat")
    assert code == 1, result
    assert result["accepts_aes128"] is True
    by_mode = modes(result)
    assert by_mode["aes128-tls13"]["cipher_suite"] == "TLS_AES_128_GCM_SHA256"
    assert by_mode["aes128-tls13"]["tls_version"] == "1.3"
    assert by_mode["aes128-tls12"]["cipher_suite"] == "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
    assert by_mode["aes128-tls12"]["tls_version"] == "1.2"
    assert len(result["failures"]) == 2
    second = harness.openssl_client("defaults", PORT, args=AES128_13)
    assert second.cipher_suite == "TLS_AES_128_GCM_SHA256"
    # The flag covers TLS 1.3 only. The TLS 1.2 failure stays.
    code, result = check(harness, "defaults", "compat", "--allow-aes128-tls13")
    assert code == 1, result
    assert len(result["failures"]) == 1
    assert "TLS 1.2" in result["failures"][0]


def test_the_flag_turns_a_tls13_aes128_failure_into_a_finding(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "tls13-open", "compat")
    assert code == 1, result
    assert result["accepts_aes128"] is True
    assert any("TLS_AES_128_GCM_SHA256" in f for f in result["failures"])

    code, result = check(harness, "tls13-open", "compat", "--allow-aes128-tls13")
    assert code == 0, result
    assert result["pass"] is True
    # The fact stays in the result.
    assert result["accepts_aes128"] is True
    assert len(result["findings"]) == 1
    assert "TLS_AES_128_GCM_SHA256" in result["findings"][0]
    text = harness.probe("check", f"tls13-open:{PORT}", "--profile", "compat",
                         "--allow-aes128-tls13")  # fmt: skip
    assert text.exit_code == 0
    assert "finding: " in text.stdout
    assert "accepts_aes128: true" in text.stdout


def test_aes128_in_tls12_fails_with_or_without_the_flag(
    harness: Harness, servers: dict[str, Container]
) -> None:
    for flags in ((), ("--allow-aes128-tls13",)):
        code, result = check(harness, "tls12-open", "compat", *flags)
        assert code == 1, result
        assert result["accepts_aes128"] is True
        assert any("TLS 1.2" in f for f in result["failures"])
    assert harness.openssl_client("tls12-open", PORT, args=AES128_12).ok is True


def test_pq_required_makes_no_tls12_aes128_handshake(
    harness: Harness, servers: dict[str, Container]
) -> None:
    # The profile needs TLS 1.3. The classical-only handshake covers TLS 1.2.
    _, result = check(harness, "strict", "pq-required")
    assert "aes128-tls13" in modes(result)
    assert "aes128-tls12" not in modes(result)


def test_a_server_with_no_suite_of_the_profile_fails(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "aes128-only", "compat")
    assert code == 1, result
    assert result["handshakes"][0]["ok"] is False
    assert result["handshakes"][0]["alert"] == "HandshakeFailure"
    assert result["accepts_aes128"] is True


def test_cnsa_passes_a_server_with_aes256_only(
    harness: Harness, servers: dict[str, Container]
) -> None:
    code, result = check(harness, "cnsa", "cnsa")
    assert code == 0, result
    by_mode = modes(result)
    assert by_mode["profile-groups"]["offered_ciphers"] == ["TLS_AES_256_GCM_SHA384"]
    assert by_mode["profile-groups"]["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert by_mode["outside-ciphers"]["alert"] == "HandshakeFailure"
    assert "TLS_CHACHA20_POLY1305_SHA256" in by_mode["outside-ciphers"]["offered_ciphers"]
    assert not any("AES_128" in c for c in by_mode["outside-ciphers"]["offered_ciphers"])
    assert result["accepts_aes128"] is False
    assert harness.openssl_client("cnsa", PORT, groups="MLKEM1024", args=CHACHA_13).ok is False


def test_cnsa_fails_a_server_that_accepts_chacha20(
    harness: Harness, servers: dict[str, Container]
) -> None:
    """PRB-R20: the cnsa profile holds AES-256-GCM only."""
    code, result = check(harness, "cnsa-chacha", "cnsa")
    assert code == 1, result
    assert modes(result)["outside-ciphers"]["cipher_suite"] == "TLS_CHACHA20_POLY1305_SHA256"
    assert any("TLS_CHACHA20_POLY1305_SHA256" in f for f in result["failures"])
    second = harness.openssl_client("cnsa-chacha", PORT, groups="MLKEM1024", args=CHACHA_13)
    assert second.cipher_suite == "TLS_CHACHA20_POLY1305_SHA256"


def test_cnsa_with_the_flag_still_fails_on_aes128(
    harness: Harness, servers: dict[str, Container]
) -> None:
    for flags in ((), ("--allow-aes128-tls13",)):
        code, result = check(harness, "cnsa-aes128", "cnsa", *flags)
        assert code == 1, result
        assert result["accepts_aes128"] is True
        assert result["findings"] == []
        assert any("TLS_AES_128_GCM_SHA256" in f for f in result["failures"])


def test_profile_prints_the_cipher_lists(harness: Harness, servers: dict[str, Container]) -> None:
    suites = harness.probe("profile", "compat", "--syntax", "openssl-ciphersuites")
    assert suites.stdout.strip() == STRICT_CIPHERSUITES
    ciphers = harness.probe("profile", "compat", "--syntax", "openssl-ciphers")
    assert ciphers.stdout.strip() == STRICT_CIPHERS
    assert harness.probe("profile", "cnsa", "--syntax", "openssl-ciphersuites").stdout.strip() == (
        "TLS_AES_256_GCM_SHA384"
    )
    assert harness.probe("profile", "cnsa", "--syntax", "openssl-ciphers").stdout.strip() == ""
