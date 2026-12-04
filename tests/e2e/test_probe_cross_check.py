"""M2.12: `check --cross-check` (PRB-R15, PRB-R16).

The probe runs from the pqtk-nginx image, which holds the probe and the OpenSSL
3.5 CLI. The servers are `openssl s_server`.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pqtk_harness import Container, Harness

PORT = 4433


@pytest.fixture(scope="module")
def servers(harness: Harness, nginx_image: str) -> Iterator[dict[str, Container]]:
    start = harness.openssl_server
    aes256 = "TLS_AES_256_GCM_SHA384"
    yield {
        # A classical group that the probe cannot offer, next to the hybrid group.
        "hybrid-and-p521": start("hybrid-and-p521", "X25519MLKEM768:secp521r1", PORT),
        "tiered-p521": start("tiered-p521", "X25519MLKEM768/secp521r1", PORT),
        "hybrid-and-ffdhe": start("hybrid-and-ffdhe", "X25519MLKEM768:ffdhe3072", PORT),
        "hybrid-only": start("hybrid-only", "X25519MLKEM768", PORT),
        "cnsa": start("cnsa", "SecP384r1MLKEM1024:MLKEM1024", PORT, ciphersuites=aes256,
                      extra=["-tls1_3"]),
    }  # fmt: skip


def check(
    harness: Harness, image: str, server: str, profile: str, *flags: str
) -> tuple[int, dict[str, Any]]:
    run = harness.probe_with_openssl(
        image, "check", f"{server}:{PORT}", "--profile", profile, "--json", "--timeout", "5", *flags
    )
    assert run.exit_code in (0, 1), run.stdout + run.stderr
    return run.exit_code, run.json


def cross(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {h["group"]: h for h in result["cross_check"]["handshakes"]}


def test_pq_required_misses_secp521r1_without_the_flag_and_fails_with_it(
    harness: Harness, nginx_image: str, servers: dict[str, Container]
) -> None:
    """PRB-R15 and PRB-R16."""
    # The server takes a classical handshake: OpenSSL proves it.
    second = harness.openssl_client("hybrid-and-p521", PORT, groups="secp521r1")
    assert second.negotiated_group == "secp521r1"

    # Without the flag the probe cannot see it. The result says what it did not test.
    code, result = check(harness, nginx_image, "hybrid-and-p521", "pq-required")
    assert code == 0, result
    assert "secp521r1" in result["not_tested"]
    assert result["cross_check"] is None

    code, result = check(harness, nginx_image, "hybrid-and-p521", "pq-required", "--cross-check")
    assert code == 1, result
    assert result["cross_check"]["tool"].startswith("OpenSSL 3.5")
    handshakes = cross(result)
    assert handshakes["secp521r1"]["negotiated_group"] == "secp521r1"
    assert handshakes["secp521r1"]["offered_groups"] == ["secp521r1"]
    assert handshakes["X448"]["refused"] is True
    assert len(result["failures"]) == 1
    assert "secp521r1" in result["failures"][0]
    assert "cross-check" in result["failures"][0]
    assert result["not_tested"] == []


def test_pq_required_fails_on_a_finite_field_group(
    harness: Harness, nginx_image: str, servers: dict[str, Container]
) -> None:
    code, result = check(harness, nginx_image, "hybrid-and-ffdhe", "pq-required", "--cross-check")
    assert code == 1, result
    assert cross(result)["ffdhe3072"]["negotiated_group"] == "ffdhe3072"
    assert any("ffdhe3072" in f for f in result["failures"])
    second = harness.openssl_client("hybrid-and-ffdhe", PORT, groups="ffdhe3072")
    assert second.negotiated_group == "ffdhe3072"


def test_pq_required_passes_with_the_flag_and_tests_every_group(
    harness: Harness, nginx_image: str, servers: dict[str, Container]
) -> None:
    code, result = check(harness, nginx_image, "hybrid-only", "pq-required", "--cross-check")
    assert code == 0, result
    assert result["not_tested"] == []
    handshakes = cross(result)
    assert len(handshakes) == 8
    for group in ("secp521r1", "X448", "ffdhe2048", "ffdhe8192"):
        assert handshakes[group]["refused"] is True, group
    # The server does not have this group of the profile. That is a report, not a failure.
    assert handshakes["SecP384r1MLKEM1024"]["refused"] is True


def test_cnsa_with_the_flag_tests_secp384r1mlkem1024(
    harness: Harness, nginx_image: str, servers: dict[str, Container]
) -> None:
    code, result = check(harness, nginx_image, "cnsa", "cnsa")
    assert code == 0, result
    assert "SecP384r1MLKEM1024" in result["not_tested"]

    code, result = check(harness, nginx_image, "cnsa", "cnsa", "--cross-check")
    assert code == 0, result
    assert result["not_tested"] == []
    assert cross(result)["SecP384r1MLKEM1024"]["negotiated_group"] == "SecP384r1MLKEM1024"
    second = harness.openssl_client("cnsa", PORT, groups="SecP384r1MLKEM1024")
    assert second.negotiated_group == "SecP384r1MLKEM1024"


def test_compat_cross_check_is_a_preference_test(
    harness: Harness, nginx_image: str, servers: dict[str, Container]
) -> None:
    # One tier: a secp521r1 key share gets secp521r1. The probe alone cannot see it.
    code, result = check(harness, nginx_image, "hybrid-and-p521", "compat")
    assert code == 0, result
    code, result = check(harness, nginx_image, "hybrid-and-p521", "compat", "--cross-check")
    assert code == 1, result
    handshake = cross(result)["secp521r1"]
    assert handshake["offered_groups"] == ["secp521r1", "X25519MLKEM768", "SecP256r1MLKEM768"]
    assert handshake["negotiated_group"] == "secp521r1"
    assert any("does not prefer" in f and "secp521r1" in f for f in result["failures"])

    # Two tiers: the same key share gets the hybrid group.
    code, result = check(harness, nginx_image, "tiered-p521", "compat", "--cross-check")
    assert code == 0, result
    assert cross(result)["secp521r1"]["negotiated_group"] == "X25519MLKEM768"
    assert result["not_tested"] == []


def test_cross_check_text_output(
    harness: Harness, nginx_image: str, servers: dict[str, Container]
) -> None:
    run = harness.probe_with_openssl(
        nginx_image, "check", f"hybrid-and-p521:{PORT}", "--profile", "pq-required", "--cross-check"
    )
    assert run.exit_code == 1
    assert "cross_check: OpenSSL 3.5" in run.stdout
    assert "secp521r1: secp521r1" in run.stdout
    assert "X448: refused" in run.stdout


def test_cross_check_with_no_openssl_gives_exit_2(
    harness: Harness, servers: dict[str, Container]
) -> None:
    # The probe image is empty: it has no `openssl`.
    run = harness.probe("check", f"hybrid-only:{PORT}", "--profile", "pq-required", "--cross-check")
    assert run.exit_code == 2
    assert "--cross-check" in run.stderr
    assert "cannot start openssl" in run.stderr
    assert run.stdout == ""
