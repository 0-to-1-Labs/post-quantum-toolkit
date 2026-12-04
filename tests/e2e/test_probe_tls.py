"""M1.3 and M1.4: the probe against `openssl s_server` (OpenSSL 3.5) with known group lists.

Covers PRB-R1 (negotiated group from a completed handshake), PRB-R10 (timeout),
and PRB-R7 (`check --profile compat` fails on a classical group).
Each group assertion has an independent second client: `openssl s_client`.
"""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest

from dk_harness import Container, Harness

PORT = 4433


@pytest.fixture(scope="module")
def hybrid_server(harness: Harness, probe_image: str) -> Iterator[Container]:
    yield harness.openssl_server("hybrid", "X25519MLKEM768/secp384r1", PORT)


@pytest.fixture(scope="module")
def classical_server(harness: Harness, probe_image: str) -> Iterator[Container]:
    yield harness.openssl_server("classical", "secp384r1", PORT)


# -- M1.3: dk-probe tls ---------------------------------------------------


def test_tls_reports_the_hybrid_group(harness: Harness, hybrid_server: Container) -> None:
    run = harness.probe("tls", f"hybrid:{PORT}", "--json")
    assert run.exit_code == 0, run.stderr
    result = run.json
    assert result["negotiated_group"] == "X25519MLKEM768"
    assert result["group_class"] == "hybrid"
    assert result["tls_version"] == "1.3"
    assert result["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert result["ok"] is True
    assert result["error"] is None
    assert result["schema"] == 1
    assert result["protocol"] == "tls"
    assert result["mode"] == "default"
    assert result["target"] == f"hybrid:{PORT}"
    # The independent client agrees.
    second = harness.openssl_client("hybrid", PORT)
    assert second.negotiated_group == "X25519MLKEM768"
    assert second.cipher_suite == result["cipher_suite"]


def test_tls_reports_the_classical_group(harness: Harness, classical_server: Container) -> None:
    run = harness.probe("tls", f"classical:{PORT}", "--json")
    assert run.exit_code == 0, run.stderr
    result = run.json
    assert result["negotiated_group"] == "secp384r1"
    assert result["group_class"] == "classical"
    assert result["tls_version"] == "1.3"
    assert result["ok"] is True
    second = harness.openssl_client("classical", PORT)
    assert second.negotiated_group == "secp384r1"


def test_tls_text_output_names_the_group(harness: Harness, hybrid_server: Container) -> None:
    run = harness.probe("tls", f"hybrid:{PORT}")
    assert run.exit_code == 0
    assert "negotiated_group: X25519MLKEM768" in run.stdout
    assert "group_class: hybrid" in run.stdout


def test_tls_unreachable_target_gives_exit_2_within_the_timeout(
    harness: Harness, probe_image: str
) -> None:
    # 192.0.2.1 is TEST-NET-1 (RFC 5737). No host answers there.
    start = time.monotonic()
    run = harness.probe("tls", "192.0.2.1:443", "--json", "--timeout", "3")
    elapsed = time.monotonic() - start
    assert run.exit_code == 2
    result = run.json
    assert result["ok"] is False
    assert result["negotiated_group"] is None
    assert result["error"]
    assert elapsed < 3 + 6, f"the probe took {elapsed:.1f}s with a 3s timeout"


def test_tls_refused_connection_gives_exit_2(harness: Harness, hybrid_server: Container) -> None:
    run = harness.probe("tls", "hybrid:9", "--json", "--timeout", "3")
    assert run.exit_code == 2
    assert run.json["ok"] is False


def test_tls_unknown_host_gives_exit_2(harness: Harness, probe_image: str) -> None:
    run = harness.probe("tls", "no-such-host.invalid:443", "--json", "--timeout", "3")
    assert run.exit_code == 2
    assert run.json["ok"] is False


@pytest.mark.parametrize(
    "args",
    [
        ["tls"],
        ["tls", "no-port"],
        ["tls", "host:99999"],
        ["tls", "hybrid:4433", "--mode", "classical-key-share"],  # internal, not a CLI mode
        ["tls", "hybrid:4433", "--mode", "no-such-mode"],
        ["no-such-command"],
        ["check", "hybrid:4433"],
        ["check", "hybrid:4433", "--profile", "pq-required"],  # M2 adds the other profiles
    ],
)
def test_usage_errors_give_exit_64(harness: Harness, probe_image: str, args: list[str]) -> None:
    run = harness.probe(*args)
    assert run.exit_code == 64, run.stdout + run.stderr
    assert run.stderr.strip()


# -- M1.4: dk-probe check --profile compat --------------------------------


def test_check_compat_passes_on_a_hybrid_server(harness: Harness, hybrid_server: Container) -> None:
    run = harness.probe("check", f"hybrid:{PORT}", "--profile", "compat", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    assert result["pass"] is True
    assert result["profile"] == "compat"
    assert result["failures"] == []
    assert result["handshakes"][0]["negotiated_group"] == "X25519MLKEM768"


def test_check_compat_fails_on_a_classical_server(
    harness: Harness, classical_server: Container
) -> None:
    run = harness.probe("check", f"classical:{PORT}", "--profile", "compat", "--json")
    assert run.exit_code == 1
    result = run.json
    assert result["pass"] is False
    assert result["handshakes"][0]["negotiated_group"] == "secp384r1"
    assert any("secp384r1" in failure and "classical" in failure for failure in result["failures"])
    # The independent client confirms that the server is classical.
    assert harness.openssl_client("classical", PORT).negotiated_group == "secp384r1"


def test_check_compat_text_output_gives_the_reason(
    harness: Harness, classical_server: Container
) -> None:
    run = harness.probe("check", f"classical:{PORT}", "--profile", "compat")
    assert run.exit_code == 1
    assert "FAIL" in run.stdout
    assert "secp384r1" in run.stdout


def test_check_gives_exit_2_when_no_handshake_completes(
    harness: Harness, hybrid_server: Container
) -> None:
    run = harness.probe("check", "hybrid:9", "--profile", "compat", "--json", "--timeout", "3")
    assert run.exit_code == 2
    assert run.json["pass"] is False


# -- the profile group list that the images render ------------------------


def test_profile_prints_the_openssl_group_list(harness: Harness, probe_image: str) -> None:
    run = harness.probe("profile", "compat")
    assert run.exit_code == 0
    assert run.stdout.strip() == "X25519MLKEM768:SecP256r1MLKEM768/secp384r1"


def test_profile_fallback_override_cannot_remove_the_hybrid_tier(
    harness: Harness, probe_image: str
) -> None:
    run = harness.probe("profile", "compat", "--fallback-groups", "secp521r1")
    assert run.stdout.strip() == "X25519MLKEM768:SecP256r1MLKEM768/secp521r1"
    empty = harness.probe("profile", "compat", "--fallback-groups", "")
    assert empty.stdout.strip() == "X25519MLKEM768:SecP256r1MLKEM768"
    for bad in ["X25519MLKEM768", "bogus", "secp384r1;", "secp384r1 X25519"]:
        refused = harness.probe("profile", "compat", "--fallback-groups", bad)
        assert refused.exit_code == 64, bad
        assert refused.stdout == ""
