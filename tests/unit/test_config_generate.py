"""The config generator: data rules, version logic, fragments, and refusals.

Covers GEN-R1 to GEN-R4, GEN-R9, GEN-R12, GEN-R14, GEN-R15, GEN-R17, and GEN-R18.
"""

from __future__ import annotations

import datetime
import os
import re
import tomllib
from pathlib import Path

import pytest

import pqtk_config
from pqtk_config import Refusal, data, generate, versions
from pqtk_harness.versions import REPO_ROOT

GOLDEN = REPO_ROOT / "tests" / "golden" / "config"
UPDATE = os.environ.get("PQTK_UPDATE_GOLDEN") == "1"
SUPPORT_TEXT = (REPO_ROOT / "support.toml").read_text()
PROFILES_TEXT = (REPO_ROOT / "profiles.toml").read_text()
TODAY = datetime.date(2026, 12, 4)

# The tested versions of each server: (server, version, lib, lib version).
TESTED = [
    ("nginx", "1.31.10", "openssl", "3.5.9"),
    ("haproxy", "3.4.9", "openssl", "3.5.9"),
    ("apache", "2.4.71", "openssl", "3.5.9"),
    ("caddy", "2.11.9", "go", "1.27.3"),
    ("traefik", "3.8.0", "go", "1.27.4"),
    ("envoy", "1.39.6", "boringssl", "1.39.6"),
]
PROFILES = ["compat", "pq-required", "cnsa"]
CELLS = [(*server, profile) for server in TESTED for profile in PROFILES]
FULL = [server for server in TESTED if server[0] in ("envoy", "traefik")]


def make(server: tuple[str, str, str, str], profile: str, **more: object) -> pqtk_config.Fragment:
    return generate(*server, profile, today=TODAY, **more)  # type: ignore[arg-type]


def golden(name: str, text: str) -> None:
    path = GOLDEN / name
    if UPDATE:
        path.write_text(text)
    assert path.is_file(), f"no golden file {path}; run with PQTK_UPDATE_GOLDEN=1 and review it"
    assert text == path.read_text()


# -- Version logic (GEN-R2) ---------------------------------------------------


@pytest.mark.parametrize(
    ("version", "spec", "expected"),
    [
        ("1.30.8", ">=1.30.8", True),
        ("1.30.7", ">=1.30.8", False),
        ("1.31", ">=1.30.8", True),
        ("3.5", ">=3.5.0", True),
        ("3.5.0", ">=3.5", True),
        ("3.3.19-0cd243e", ">=3.3.19", True),
        ("v2.11.9", ">=2.11.9", True),
        ("2.0.0", ">=1.30.8,<2", False),
        ("1.99", ">=1.30.8,<2", True),
        ("3.10.0", ">3.9", True),
        ("0.1", "*", True),
        ("4.0", "==4", True),
    ],
)
def test_version_ranges(version: str, spec: str, expected: bool) -> None:
    assert versions.in_range(version, spec) is expected


@pytest.mark.parametrize("bad", ["", "latest", "x1.2"])
def test_a_version_with_no_number_is_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="not a version number"):
        versions.parse_version(bad)
    with pytest.raises(Refusal, match="not a version number"):
        generate("nginx", bad, "openssl", "3.5.9", "compat")


def test_a_library_below_the_minimum_is_refused_and_the_minimum_is_named() -> None:
    with pytest.raises(Refusal) as refusal:
        generate("nginx", "1.24.0", "openssl", "3.0.13", "compat")
    assert "openssl >=3.5.0" in str(refusal.value)
    assert "openssl 3.0.13 has no hybrid group" in str(refusal.value)
    with pytest.raises(Refusal, match=r"go >=1\.24"):
        generate("caddy", "2.7.0", "go", "1.21.0", "compat")


def test_a_version_below_the_tested_range_is_marked_not_verified() -> None:
    fragment = generate("nginx", "1.24.0", "openssl", "3.5.2", "compat", today=TODAY)
    assert fragment.verified is False
    notes = [w for w in fragment.warnings if w.startswith("not verified")]
    assert len(notes) == 2
    assert "openssl 3.5.2 is not in the tested range (>=3.5.9)" in notes[0]
    assert "nginx 1.24.0 is not in the tested range (>=1.30.8)" in notes[1]
    assert make(TESTED[0], "compat").verified is True


def test_a_library_that_the_data_does_not_have_is_refused() -> None:
    with pytest.raises(Refusal, match="nginx with the TLS library boringssl is not in the support"):
        generate("nginx", "1.31.10", "boringssl", "1", "compat")


def test_an_unknown_server_or_profile_is_refused() -> None:
    with pytest.raises(Refusal, match="unknown server: iis"):
        generate("iis", "10", "schannel", "1", "compat")
    with pytest.raises(Refusal, match="unknown profile: strict"):
        make(TESTED[0], "strict")


# -- Data rules (GEN-R3) ------------------------------------------------------


@pytest.mark.parametrize("field", ["source", "verified", "confidence"])
def test_an_entry_with_no_source_date_or_confidence_is_refused(field: str) -> None:
    pattern = re.compile(rf'^{field} = "[^"]*"\n', re.MULTILINE)
    assert len(pattern.findall(SUPPORT_TEXT)) == 6
    broken = pattern.sub("", SUPPORT_TEXT, count=1)
    with pytest.raises(data.DataError, match=f"server nginx: no {field}"):
        data.parse(broken, PROFILES_TEXT)


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ('confidence = "tested"', 'confidence = "guess"', "confidence must be one of"),
        ('verified = "2026-12-04"', 'verified = "last week"', "verified is not a date"),
        ('X25519 = "x25519"', 'NoGroup = "x"', "NoGroup is not a canonical group name"),
        ('versions = ">=1.30.8"', 'versions = "new"', "not a version range"),
        ('display = "nginx"', 'display = "nginx"\nmood = "good"', "unknown field mood"),
        ("schema = 1", "schema = 2", "schema 2 is not supported"),
    ],
)
def test_a_bad_entry_is_refused(old: str, new: str, reason: str) -> None:
    assert SUPPORT_TEXT.count(old) >= 1
    broken = SUPPORT_TEXT.replace(old, new, 1)
    with pytest.raises((data.DataError, ValueError), match=reason):
        data.parse(broken, PROFILES_TEXT)


def test_every_entry_of_the_real_file_has_its_proof_fields() -> None:
    support = data.load()
    assert set(support.servers) == {"nginx", "haproxy", "apache", "caddy", "traefik", "envoy"}
    for server in support.servers.values():
        assert server.source
        assert server.confidence == "tested"
        assert server.verified <= TODAY


# -- Fragments (GEN-R1): golden files, 6 servers x 3 profiles ----------------


@pytest.mark.parametrize("cell", CELLS, ids=lambda cell: f"{cell[0]}-{cell[4]}")
def test_golden_fragment(cell: tuple[str, str, str, str, str]) -> None:
    *server, profile = cell
    try:
        fragment = make(tuple(server), profile)  # type: ignore[arg-type]
        text = fragment.text + "".join(f"WARNING: {w}\n" for w in fragment.warnings)
        text += f"VERIFY: {fragment.verify_command}\n"
    except Refusal as refusal:
        text = f"REFUSED: {refusal}\n"
    golden(f"{server[0]}-{profile}.txt", text)


@pytest.mark.parametrize("server", FULL, ids=lambda server: server[0])
def test_golden_full_config(server: tuple[str, str, str, str]) -> None:
    """GEN-R15."""
    fragment = make(server, "compat", fmt="full", backend="backend:80")
    assert fragment.format == "full"
    golden(f"{server[0]}-compat-full.txt", fragment.text)
    assert len(fragment.files) == (2 if server[0] == "traefik" else 1)


def test_only_cnsa_on_three_servers_is_refused() -> None:
    refused = []
    for *server, profile in CELLS:
        try:
            make(tuple(server), profile)  # type: ignore[arg-type]
        except Refusal as refusal:
            assert "cannot limit the TLS 1.3 cipher suites" in str(refusal)
            refused.append((server[0], profile))
    assert refused == [("caddy", "cnsa"), ("traefik", "cnsa"), ("envoy", "cnsa")]


def test_the_full_format_exists_for_envoy_and_traefik_only() -> None:
    with pytest.raises(Refusal, match="the full format exists for envoy and traefik only"):
        make(TESTED[0], "compat", fmt="full")
    with pytest.raises(Refusal, match="backend must be host:port"):
        make(FULL[0], "compat", fmt="full", backend="backend")
    with pytest.raises(Refusal, match="cert has a character that is not permitted"):
        make(FULL[0], "compat", fmt="full", cert="/certs/a b")


def test_the_full_examples_in_docs_are_current() -> None:
    """GEN-R15: `docs/` holds one full example per server."""
    examples = REPO_ROOT / "docs" / "examples"
    for server in FULL:
        fragment = make(server, "compat", fmt="full", backend="app:8080")
        for name, content in fragment.files.items():
            path = examples / f"{server[0]}-full" / name
            if UPDATE:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            assert path.read_text() == content, f"{path} is not current"


# -- Content rules ------------------------------------------------------------


@pytest.mark.parametrize("cell", CELLS, ids=lambda cell: f"{cell[0]}-{cell[4]}")
def test_no_fragment_has_an_old_protocol_or_a_weak_suite(
    cell: tuple[str, str, str, str, str],
) -> None:
    *server, profile = cell
    try:
        fragment = make(tuple(server), profile)  # type: ignore[arg-type]
    except Refusal:
        return
    config = "\n".join(line for line in fragment.text.splitlines() if not line.startswith("#"))
    for bad in ("TLSv1 ", "TLSv1.1", "TLSv1_0", "TLSv1_1", "tls1.0", "tls1.1", "VersionTLS10",
                "VersionTLS11", "AES128", "AES_128", "CBC", "EXPORT", "RC4", "3DES",
                "NULL"):  # fmt: skip
        assert bad not in config, f"{server[0]} {profile}: {bad}"
    tls12 = profile == "compat"
    assert bool(fragment.ciphers_tls12) is tls12
    assert bool(fragment.classical_groups) is tls12


def test_openssl_servers_keep_the_tier_separator() -> None:
    """GEN-R13: with ":" only, a classical key share gets a classical handshake."""
    for server in TESTED[:3]:
        assert make(server, "compat").groups == "X25519MLKEM768:SecP256r1MLKEM768/secp384r1"
        assert make(server, "cnsa").groups == "MLKEM1024/SecP384r1MLKEM1024"
    for server in TESTED[3:]:
        assert "/" not in make(server, "compat").groups


def test_a_group_that_the_server_lacks_is_omitted_with_a_warning() -> None:
    """GEN-R14."""
    fragment = make(TESTED[3], "pq-required")  # Caddy
    assert fragment.groups == "x25519mlkem768"
    assert fragment.omitted_groups == ["SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
    assert any(
        "does not support SecP256r1MLKEM768, SecP384r1MLKEM1024" in w for w in fragment.warnings
    )
    assert make(TESTED[0], "pq-required").omitted_groups == []


def test_the_warnings(tmp_path: Path) -> None:
    nginx = make(TESTED[0], "compat")
    assert any("classical fallback is ON (secp384r1)" in w for w in nginx.warnings)
    # GEN-R20: the comment names the fallback connections as not protected.
    assert (
        "# Classical fallback is ON (secp384r1). These connections, and every TLS 1.2 connection, "
        "have no protection against an attack on classical key exchange."
    ) in nginx.text
    assert "quantum" not in nginx.text.lower()
    assert not any("fallback" in w for w in make(TESTED[0], "pq-required").warnings)
    assert any("not a CNSA 2.0 compliance claim" in w for w in make(TESTED[0], "cnsa").warnings)
    for server in TESTED[3:]:  # Caddy, Traefik, Envoy: GEN-R17
        fragment = make(server, "compat")
        assert any("accepts TLS_AES_128_GCM_SHA256 in TLS 1.3" in w for w in fragment.warnings)
        assert fragment.ciphers_tls13 == ""
        assert fragment.verify_command.endswith("--allow-aes128-tls13")
    for server in (TESTED[2], TESTED[3], TESTED[4]):  # no log variable
        assert any("cannot log the negotiated group" in w for w in make(server, "compat").warnings)


def test_the_log_directive_is_in_the_fragment_where_the_server_has_one() -> None:
    """GEN-R9."""
    assert "$ssl_curve" in make(TESTED[0], "compat").text
    assert "%[ssl_fc_curve]" in make(TESTED[1], "compat").text
    for server in (TESTED[0], TESTED[1], TESTED[5]):
        # The same field names as the access log schema of the images.
        for field in ("tls_version", "tls_group", "tls_cipher", "client_addr", "service"):
            assert field in make(server, "compat").text, (server[0], field)
    assert "%DOWNSTREAM_TLS_GROUP%" in make(TESTED[5], "compat").text


def test_an_entry_older_than_90_days_gives_a_warning() -> None:
    """GEN-R4, with a fixed clock."""

    def stale(today: datetime.date) -> bool:
        fragment = generate(*TESTED[0], "compat", today=today)
        return any("days old" in w for w in fragment.warnings)

    assert not stale(datetime.date(2026, 12, 4))
    assert not stale(datetime.date(2027, 3, 4))  # 90 days
    assert stale(datetime.date(2027, 3, 5))  # 91 days


def test_the_fallback_override() -> None:
    fragment = make(TESTED[0], "compat", fallback=["secp521r1"])
    assert fragment.groups == "X25519MLKEM768:SecP256r1MLKEM768/secp521r1"
    assert make(TESTED[0], "compat", fallback=[]).groups == "X25519MLKEM768:SecP256r1MLKEM768"
    assert make(TESTED[4], "compat", fallback=["secp521r1"]).groups.endswith(":CurveP521")
    for fallback, reason in [
        (["X25519MLKEM768"], "classical groups only"),
        (["bogus"], "unknown group: bogus"),
    ]:
        with pytest.raises(Refusal, match=reason):
            make(TESTED[0], "compat", fallback=fallback)
    with pytest.raises(Refusal, match="Caddy does not support the group X448"):
        make(TESTED[3], "compat", fallback=["X448"])
    with pytest.raises(Refusal, match="no fallback tier"):
        make(TESTED[0], "pq-required", fallback=["secp384r1"])


# -- GEN-R18: one source for the lists ---------------------------------------


def test_the_lists_equal_the_server_table_of_the_probe() -> None:
    """`support.toml` and the `[servers]` table of `profiles.toml` cannot disagree.
    The e2e suite compares the same lists with the output of the real probe."""
    probe = tomllib.loads(PROFILES_TEXT)["servers"]
    support = data.load()
    assert set(probe) <= set(support.servers)
    for name, entry in probe.items():
        server = support.servers[name]
        assert server.groups == entry.get("groups"), name
        assert (server.tier_separator == "/") == entry.get("tiers", False), name
        assert server.tls13_ciphers == entry.get("tls13_ciphers", True), name
        assert server.cipher_names == entry["cipher_names"], name


@pytest.mark.parametrize("name", ["nginx", "haproxy", "caddy", "envoy"])
def test_each_directive_of_a_fragment_is_in_the_image_template(name: str) -> None:
    """Plan M4.9: the image template and the generator use the same directives."""
    directives = {
        "nginx": ["ssl_protocols", "ssl_ecdh_curve", "ssl_conf_command Ciphersuites",
                  "ssl_ciphers", "ssl_prefer_server_ciphers on"],
        "haproxy": ["ssl-default-bind-options ssl-min-ver", "ssl-default-bind-curves",
                    "ssl-default-bind-ciphersuites", "ssl-default-bind-ciphers"],
        "caddy": ["protocols tls1.2 tls1.3", "curves ", "ciphers "],
        "envoy": ["tls_minimum_protocol_version: TLSv1_2", "tls_maximum_protocol_version: TLSv1_3",
                  "ecdh_curves: [", "cipher_suites: ["],
    }[name]  # fmt: skip
    server = next(s for s in TESTED if s[0] == name)
    fragment = make(server, "compat").text
    (template,) = (REPO_ROOT / "images" / name).glob("*.template")
    for directive in directives:
        assert directive in fragment, directive
        assert directive in template.read_text(), directive
