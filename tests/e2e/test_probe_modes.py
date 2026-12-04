"""M2.2 and M2.3: the probe modes and the preference test.

Covers PRB-R2 (three modes) and PRB-R13 (the server prefers a hybrid group when
the client sends a key share for a classical group only).
The servers are `openssl s_server` (OpenSSL 3.5) with known group lists.
Each group assertion has an independent second client: `openssl s_client`.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness

PORT = 4433

# The server group lists.
SERVERS = {
    "hybrid-only": "X25519MLKEM768",
    "classical-only": "secp384r1",
    "mixed": "X25519MLKEM768/secp384r1",
    # One tier: the server takes the group of the client's key share.
    "colon": "X25519MLKEM768:secp384r1",
    # The only classical group is X25519. A secp384r1 key share proves nothing here.
    "colon-x25519": "X25519MLKEM768:X25519",
}

# What `openssl s_client` offers for each probe mode. The probe cannot offer
# more groups than these (spec 11).
CLIENT_GROUPS = {
    "default": "X25519MLKEM768:SecP256r1MLKEM768:MLKEM768:MLKEM1024:X25519:secp256r1:secp384r1",
    "pq-only": "X25519MLKEM768:SecP256r1MLKEM768:MLKEM768:MLKEM1024",
    "classical-only": "X25519:secp256r1:secp384r1",
}

# The nine cells of the plan: (server, mode) -> the exact group, or None for a refused handshake.
MATRIX = [
    ("hybrid-only", "default", "X25519MLKEM768"),
    ("hybrid-only", "pq-only", "X25519MLKEM768"),
    ("hybrid-only", "classical-only", None),
    ("classical-only", "default", "secp384r1"),
    ("classical-only", "pq-only", None),
    ("classical-only", "classical-only", "secp384r1"),
    ("mixed", "default", "X25519MLKEM768"),
    ("mixed", "pq-only", "X25519MLKEM768"),
    ("mixed", "classical-only", "secp384r1"),
]


@pytest.fixture(scope="module")
def servers(harness: Harness, probe_image: str) -> Iterator[dict[str, Container]]:
    yield {alias: harness.openssl_server(alias, groups, PORT) for alias, groups in SERVERS.items()}


# -- M2.2: the modes ------------------------------------------------------


@pytest.mark.parametrize(("server", "mode", "group"), MATRIX)
def test_mode_matrix(
    harness: Harness, servers: dict[str, Container], server: str, mode: str, group: str | None
) -> None:
    run = harness.probe("tls", f"{server}:{PORT}", "--mode", mode, "--json", "--timeout", "5")
    result = run.json
    second = harness.openssl_client(server, PORT, groups=CLIENT_GROUPS[mode])
    assert result["mode"] == mode
    if group is None:
        # The server refuses the handshake. The probe reports the alert, not a group.
        assert run.exit_code == 2
        assert result["ok"] is False
        assert result["negotiated_group"] is None
        assert result["group_class"] is None
        assert "HandshakeFailure" in result["error"]
        assert second.negotiated_group is None
        assert "handshake failure" in second.raw
    else:
        assert run.exit_code == 0, run.stdout + run.stderr
        assert result["ok"] is True
        assert result["negotiated_group"] == group
        assert second.negotiated_group == group


def test_pq_only_never_reports_a_classical_group(
    harness: Harness, servers: dict[str, Container]
) -> None:
    for server in SERVERS:
        result = harness.probe("tls", f"{server}:{PORT}", "--mode", "pq-only", "--json").json
        assert result["group_class"] in ("hybrid", "pq", None), server


def test_classical_only_never_reports_a_hybrid_group(
    harness: Harness, servers: dict[str, Container]
) -> None:
    for server in SERVERS:
        result = harness.probe("tls", f"{server}:{PORT}", "--mode", "classical-only", "--json").json
        assert result["group_class"] in ("classical", None), server


def test_the_group_after_a_hello_retry_is_the_final_group(
    harness: Harness, servers: dict[str, Container]
) -> None:
    # The probe sends a key share for X25519. The server has secp384r1 only, so it asks for a retry.
    run = harness.probe("tls", f"classical-only:{PORT}", "--mode", "classical-only", "--json")
    result = run.json
    assert result["negotiated_group"] == "secp384r1"
    assert result["hello_retry"] is True
    # No retry when the first key share fits.
    direct = harness.probe("tls", f"hybrid-only:{PORT}", "--json").json
    assert direct["hello_retry"] is False


def test_the_preference_test_runs_in_default_mode_only(
    harness: Harness, servers: dict[str, Container]
) -> None:
    for mode in ("pq-only", "classical-only"):
        result = harness.probe("tls", f"mixed:{PORT}", "--mode", mode, "--json").json
        assert result["preference"] is None, mode
    # A classical first handshake: there is no hybrid group to prefer.
    result = harness.probe("tls", f"classical-only:{PORT}", "--json").json
    assert result["preference"] is None


# -- M2.3: the preference test --------------------------------------------


def key_share_results(result: dict[str, object]) -> dict[str, dict[str, object]]:
    preference = result["preference"]
    assert isinstance(preference, dict)
    return {h["key_share"]: h for h in preference["handshakes"]}


def test_a_tiered_server_prefers_hybrid(harness: Harness, servers: dict[str, Container]) -> None:
    run = harness.probe("tls", f"mixed:{PORT}", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    assert result["negotiated_group"] == "X25519MLKEM768"
    assert result["key_share"] is None
    preference = result["preference"]
    assert preference["server_prefers_hybrid"] is True
    assert preference["classical_groups"] == []
    assert preference["error"] is None
    shares = key_share_results(result)
    assert sorted(shares) == ["X25519", "secp256r1", "secp384r1"]
    for share, handshake in shares.items():
        assert handshake["mode"] == "classical-key-share"
        assert handshake["negotiated_group"] == "X25519MLKEM768", share
        # The server did not take the classical key share. It asked for a hybrid one.
        assert handshake["hello_retry"] is True, share
        assert handshake["preference"] is None
    # The independent client: a secp384r1 key share, and the hybrid group in the list.
    second = harness.openssl_client("mixed", PORT, groups="secp384r1:X25519MLKEM768")
    assert second.negotiated_group == "X25519MLKEM768"


def test_a_one_tier_server_does_not_prefer_hybrid(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("tls", f"colon:{PORT}", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    # A modern client still gets the hybrid group. Only the preference test shows the fault.
    assert result["negotiated_group"] == "X25519MLKEM768"
    preference = result["preference"]
    assert preference["server_prefers_hybrid"] is False
    assert preference["classical_groups"] == ["secp384r1"]
    shares = key_share_results(result)
    assert shares["secp384r1"]["negotiated_group"] == "secp384r1"
    assert shares["secp384r1"]["hello_retry"] is False
    # The server has no X25519: that key share cannot give a classical handshake.
    assert shares["X25519"]["negotiated_group"] == "X25519MLKEM768"
    second = harness.openssl_client("colon", PORT, groups="secp384r1:X25519MLKEM768")
    assert second.negotiated_group == "secp384r1"


def test_the_preference_test_tries_each_classical_group(
    harness: Harness, servers: dict[str, Container]
) -> None:
    # A secp384r1 key share alone passes this server. The X25519 key share does not.
    result = harness.probe("tls", f"colon-x25519:{PORT}", "--json").json
    preference = result["preference"]
    assert preference["server_prefers_hybrid"] is False
    assert preference["classical_groups"] == ["X25519"]
    shares = key_share_results(result)
    assert shares["secp384r1"]["negotiated_group"] == "X25519MLKEM768"
    assert shares["X25519"]["negotiated_group"] == "X25519"
    assert (
        harness.openssl_client(
            "colon-x25519", PORT, groups="secp384r1:X25519MLKEM768"
        ).negotiated_group
        == "X25519MLKEM768"
    )
    assert (
        harness.openssl_client(
            "colon-x25519", PORT, groups="X25519:X25519MLKEM768"
        ).negotiated_group
        == "X25519"
    )


def test_tls_text_output_reports_the_preference(
    harness: Harness, servers: dict[str, Container]
) -> None:
    good = harness.probe("tls", f"mixed:{PORT}")
    assert "hello_retry: false" in good.stdout
    assert "server_prefers_hybrid: true" in good.stdout
    bad = harness.probe("tls", f"colon:{PORT}")
    assert "server_prefers_hybrid: false" in bad.stdout
    assert "secp384r1" in bad.stdout


def test_check_compat_fails_a_server_that_does_not_prefer_hybrid(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("check", f"colon:{PORT}", "--profile", "compat", "--json")
    assert run.exit_code == 1, run.stdout + run.stderr
    result = run.json
    assert result["pass"] is False
    assert result["handshakes"][0]["negotiated_group"] == "X25519MLKEM768"
    assert len(result["failures"]) == 1
    assert "secp384r1" in result["failures"][0]
    assert "prefer" in result["failures"][0]
    text = harness.probe("check", f"colon:{PORT}", "--profile", "compat")
    assert text.exit_code == 1
    assert "FAIL" in text.stdout
    assert "failure:" in text.stdout


def test_check_compat_passes_a_tiered_server(
    harness: Harness, servers: dict[str, Container]
) -> None:
    run = harness.probe("check", f"mixed:{PORT}", "--profile", "compat", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    result = run.json
    assert result["pass"] is True
    assert result["handshakes"][0]["preference"]["server_prefers_hybrid"] is True
