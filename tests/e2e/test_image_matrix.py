"""The profile matrix (plans/phase-1.md section 6): every image against every profile.

Covers IMG-R1, R2, R3, R4, R5, R7, R18, R19, R22, R23, and R24, and the security
requirement "TLS 1.0 and 1.1 are off in every profile".
Each group assertion uses two independent clients: the probe and `openssl s_client`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.images import AES128, AES256, ALL_IMAGES, ALL_PROFILES, ImageSpec
from pqtk_harness.profiles import canonical_group
from pqtk_harness.versions import pinned

PORT = 8443
HYBRID = "X25519MLKEM768"
CNSA_PQ = "MLKEM1024"
CNSA_HYBRID = "SecP384r1MLKEM1024"
CLASSICAL = "secp384r1"
CLASSICAL_CLIENT = "secp384r1:X25519:secp256r1"

SERVING = [(spec, profile) for spec in ALL_IMAGES for profile in spec.profiles]
REFUSED = [
    (spec, profile)
    for spec in ALL_IMAGES
    for profile in ALL_PROFILES
    if profile not in spec.profiles
]


def cell_id(param: tuple[ImageSpec, str]) -> str:
    return f"{param[0].id}:{param[1]}"


@dataclass
class Cell:
    """One image that serves under one profile."""

    spec: ImageSpec
    profile: str
    host: str
    container: Container

    @property
    def cnsa(self) -> bool:
        return self.profile == "cnsa"

    @property
    def first_group(self) -> str:
        """The group that a client with every group gets."""
        return CNSA_PQ if self.cnsa else HYBRID

    @property
    def client_groups(self) -> str | None:
        """The group list of a modern test client. A default OpenSSL 3.5 client
        does not offer the `cnsa` groups."""
        return f"{CNSA_PQ}:{CNSA_HYBRID}" if self.cnsa else None


@pytest.fixture(scope="module", params=SERVING, ids=cell_id)
def cell(
    request: pytest.FixtureRequest,
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
) -> Iterator[Cell]:
    spec, profile = request.param
    host = f"{spec.id}-{profile}"
    env = {"PQTK_BACKEND": "backend:80", "PQTK_PROFILE": profile, "PQTK_SERVICE": host}
    container = harness.start(build_image(spec), host, env=env)
    container.wait_for_stderr("self-test")
    harness.wait_tls(host, PORT)
    yield Cell(spec, profile, host, container)


# -- The self-test and the limits ---------------------------------------------


def test_the_self_test_prints_one_status_line(cell: Cell) -> None:
    lines = [line for line in cell.container.stderr().splitlines() if "self-test" in line]
    assert len(lines) == 1, lines
    cipher = AES256 if cell.spec.limits_tls13_ciphers else r"TLS_\w+"
    assert re.fullmatch(
        rf"{cell.spec.name}: self-test PASS: {cell.spec.version_pattern}, "
        rf"profile {cell.profile}, group {cell.first_group}, cipher {cipher}",
        lines[0],
    ), lines[0]


def test_the_startup_output_names_each_active_limit(cell: Cell) -> None:
    """IMG-R23."""
    stderr = cell.container.stderr()
    fallback = (
        "limit: classical fallback is ON (secp384r1): these connections have no protection "
        "against an attack on classical key exchange. This covers every TLS 1.2 connection."
    )
    assert (fallback in stderr) == (cell.profile == "compat")
    aes128 = f"limit: {cell.spec.name} accepts {AES128} in TLS 1.3"
    assert (aes128 in stderr) == (not cell.spec.limits_tls13_ciphers)
    # The test certificate is ECDSA P-384 with SHA-384: not weak.
    assert "the certificate is weak" not in stderr


def test_check_passes_from_another_host(harness: Harness, cell: Cell) -> None:
    run = harness.probe(
        "check", f"{cell.host}:{PORT}", "--profile", cell.profile, "--json", *cell.spec.check_flags
    )
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["pass"] is True
    assert run.json["accepts_aes128"] is (not cell.spec.limits_tls13_ciphers)


def test_check_without_the_aes128_flag_fails_on_a_proxy_with_the_limit(
    harness: Harness, cell: Cell
) -> None:
    """The limit is real: without the flag, `check` fails `pqtk-caddy` and `pqtk-envoy`."""
    if cell.spec.limits_tls13_ciphers:
        pytest.skip("this proxy applies the cipher list in TLS 1.3")
    run = harness.probe("check", f"{cell.host}:{PORT}", "--profile", cell.profile, "--json")
    assert run.exit_code == 1
    assert any(AES128 in failure for failure in run.json["failures"])


# -- Groups -------------------------------------------------------------------


def test_a_modern_client_gets_the_first_group(harness: Harness, cell: Cell) -> None:
    """IMG-R2. Two independent clients."""
    mode = ["--mode", "pq-only"] if cell.cnsa else []
    run = harness.probe("tls", f"{cell.host}:{PORT}", "--json", *mode)
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["negotiated_group"] == cell.first_group
    assert run.json["tls_version"] == "1.3"
    second = harness.openssl_client(cell.host, PORT, groups=cell.client_groups)
    assert second.ok
    assert second.negotiated_group == cell.first_group
    assert second.tls_version == "TLSv1.3"


def test_cnsa_group_rules(harness: Harness, cell: Cell) -> None:
    """`cnsa`: pure ML-KEM first; the hybrid for a client with no pure ML-KEM; nothing else."""
    if not cell.cnsa:
        pytest.skip("only for the cnsa profile")
    # The client sends a key share for the hybrid group only. The server still selects MLKEM1024.
    first = harness.openssl_client(cell.host, PORT, groups=f"{CNSA_HYBRID}:{CNSA_PQ}")
    assert first.negotiated_group == CNSA_PQ
    only_hybrid = harness.openssl_client(cell.host, PORT, groups=CNSA_HYBRID)
    assert only_hybrid.negotiated_group == CNSA_HYBRID
    # A default OpenSSL 3.5 client offers neither group.
    assert not harness.openssl_client(cell.host, PORT).ok
    for other in (HYBRID, "SecP256r1MLKEM768", "MLKEM768"):
        assert not harness.openssl_client(cell.host, PORT, groups=other).ok, other
    # The probe cannot offer SecP384r1MLKEM1024. The cross-check with OpenSSL can.
    run = harness.probe_with_openssl(
        cell.spec.tag,
        "check",
        f"{cell.host}:{PORT}",
        "--profile",
        "cnsa",
        "--cross-check",
        "--json",
    )
    assert run.exit_code == 0, run.stdout + run.stderr
    cross = {tuple(h["offered_groups"]): h for h in run.json["cross_check"]["handshakes"]}
    assert cross[(CNSA_HYBRID,)]["negotiated_group"] == CNSA_HYBRID
    assert CNSA_HYBRID not in run.json["not_tested"]


def test_a_classical_only_client(harness: Harness, cell: Cell) -> None:
    """IMG-R3: only `compat` serves a classical client, and only with secp384r1."""
    second = harness.openssl_client(cell.host, PORT, groups=CLASSICAL_CLIENT)
    run = harness.probe("tls", f"{cell.host}:{PORT}", "--mode", "classical-only", "--json")
    if cell.profile == "compat":
        assert second.ok
        assert second.negotiated_group == CLASSICAL
        assert run.json["negotiated_group"] == CLASSICAL
        assert run.json["group_class"] == "classical"
    else:
        assert not second.ok
        assert "alert" in second.raw
        assert run.exit_code == 2
        assert run.json["alert"]


def test_a_client_with_256_bit_curves_only_is_refused(harness: Harness, cell: Cell) -> None:
    """The default fallback list excludes standalone X25519 and secp256r1."""
    result = harness.openssl_client(cell.host, PORT, groups="X25519:secp256r1")
    assert not result.ok
    assert "alert" in result.raw


def test_a_classical_key_share_still_gets_the_first_tier(harness: Harness, cell: Cell) -> None:
    """IMG-R18: the client offers both and sends a key share for secp384r1 only."""
    result = harness.openssl_client(cell.host, PORT, groups=f"{CLASSICAL}:{cell.first_group}")
    assert result.ok
    assert result.negotiated_group == cell.first_group


# -- Protocol versions --------------------------------------------------------


def test_a_tls12_client(harness: Harness, cell: Cell) -> None:
    result = harness.openssl_client(cell.host, PORT, tls12=True)
    if cell.profile == "compat":
        assert result.ok
        assert result.tls_version == "TLSv1.2"
        assert result.negotiated_group == CLASSICAL
    else:
        assert not result.ok
        assert "alert" in result.raw


@pytest.mark.parametrize("version", ["-tls1", "-tls1_1"])
def test_tls10_and_tls11_are_off(harness: Harness, cell: Cell, version: str) -> None:
    """The client is OpenSSL 1.1.1; an OpenSSL 3.5 client cannot offer these versions."""
    out = harness.legacy_client(cell.host, PORT, version)
    # A handshake that did not complete has no cipher.
    assert "Cipher is (NONE)" in out, out
    assert "alert" in out, out


# -- Cipher suites (IMG-R22) --------------------------------------------------


def test_an_aes128_only_client_in_tls13(harness: Harness, cell: Cell) -> None:
    args = ["-tls1_3", "-ciphersuites", AES128]
    result = harness.openssl_client(cell.host, PORT, groups=cell.client_groups, args=args)
    if cell.spec.limits_tls13_ciphers:
        assert not result.ok
        assert "alert" in result.raw
    else:
        # The stated limit of pqtk-caddy and pqtk-envoy.
        assert result.ok
        assert result.cipher_suite == AES128


def test_an_aes128_only_client_in_tls12_is_refused(harness: Harness, cell: Cell) -> None:
    for suite in ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-SHA384"):
        result = harness.openssl_client(cell.host, PORT, args=["-tls1_2", "-cipher", suite])
        assert not result.ok, suite
        assert "alert" in result.raw


def test_the_cipher_suite_of_a_default_client(harness: Harness, cell: Cell) -> None:
    result = harness.openssl_client(cell.host, PORT, groups=cell.client_groups)
    assert result.cipher_suite == cell.spec.default_cipher


def test_chacha20(harness: Harness, cell: Cell) -> None:
    """`compat` and `pq-required` permit ChaCha20-Poly1305. `cnsa` permits AES-256-GCM only.
    The FIPS module has no ChaCha20-Poly1305 (IMG-R20), and the startup output says so."""
    chacha = "TLS_CHACHA20_POLY1305_SHA256"
    args = ["-tls1_3", "-ciphersuites", chacha]
    result = harness.openssl_client(cell.host, PORT, groups=cell.client_groups, args=args)
    limit = "limit: the FIPS module has no ChaCha20-Poly1305"
    assert (limit in cell.container.stderr()) == (cell.spec.fips and not cell.cnsa)
    if cell.cnsa or cell.spec.fips:
        assert not result.ok
    else:
        assert result.cipher_suite == chacha


# -- The request and the access log -------------------------------------------


def curl_groups(cell: Cell) -> list[str]:
    return ["--curves", CNSA_PQ] if cell.cnsa else []


def test_a_request_reaches_the_backend_and_the_log_records_the_group(
    harness: Harness, cell: Cell
) -> None:
    """IMG-R5 and IMG-R24."""
    index = harness.curl(f"https://{cell.host}:{PORT}/", *curl_groups(cell))
    assert index.status == 200
    assert "Welcome to nginx" in index.body
    path = "/matrix-request"
    response = harness.curl(
        f"https://{cell.host}:{PORT}{path}?secret=not-logged", *curl_groups(cell)
    )
    assert response.status == 404  # the backend has no such page; the answer is the backend's
    entry = cell.container.log_line_for(path)
    if cell.spec.logs_group:
        assert canonical_group(entry["tls_group"]) == cell.first_group
    else:
        assert entry["tls_group"] is None  # the stated limit of pqtk-caddy
    assert entry["tls_version"] == cell.spec.tls13_log_name
    assert entry["tls_cipher"] == cell.spec.default_cipher
    assert entry["status"] == 404
    assert entry["method"] == "GET"
    assert entry["client_addr"]
    assert entry["service"] == cell.host
    assert "not-logged" not in json.dumps(cell.container.access_log())


def test_the_log_spelling_of_a_classical_group_maps_to_the_canonical_name(
    harness: Harness, cell: Cell
) -> None:
    if cell.profile != "compat":
        pytest.skip("only compat serves a classical client")
    path = "/matrix-classical"
    response = harness.curl(f"https://{cell.host}:{PORT}{path}", "--curves", CLASSICAL)
    assert response.status == 404
    entry = cell.container.log_line_for(path)
    if cell.spec.logs_group:
        assert entry["tls_group"] == cell.spec.p384_log_name
        assert canonical_group(entry["tls_group"]) == CLASSICAL
    else:
        assert entry["tls_group"] is None


def test_stdout_holds_access_log_lines_only(cell: Cell) -> None:
    """IMG-R24: every stdout line is JSON and matches schemas/access-log.v1.json."""
    assert cell.container.access_log()


# -- The image itself ---------------------------------------------------------


def test_the_image_runs_as_uid_101(cell: Cell) -> None:
    """IMG-R7."""
    assert cell.container.inspect("{{.Config.User}}") == "101:101"
    uids = cell.container.exec("sh", "-c", "cat /proc/[0-9]*/status | grep '^Uid:'").stdout
    assert uids.strip()
    assert all(line.split()[1] == "101" for line in uids.strip().splitlines()), uids


def test_the_proxy_binary_is_the_official_one(harness: Harness, cell: Cell) -> None:
    """IMG-R1: the image adds files; it does not change the proxy or its TLS library."""
    if cell.profile != "compat":
        pytest.skip("one check per image")
    script = "sha256sum " + " ".join(cell.spec.binaries)
    stock = harness.start(
        pinned(cell.spec.base_pin),
        f"stock-{cell.spec.id}",
        certs=False,
        command=["sleep", "60"],
        entrypoint="",
    )
    ours = cell.container.exec("sh", "-c", script).stdout
    theirs = stock.exec("sh", "-c", script).stdout
    assert ours == theirs
    assert ours.count("\n") == len(cell.spec.binaries), ours


# -- A profile that the image cannot apply (IMG-R19) --------------------------


@pytest.mark.parametrize("param", REFUSED, ids=cell_id)
def test_a_profile_that_the_image_cannot_apply_stops_the_container(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    param: tuple[ImageSpec, str],
) -> None:
    spec, profile = param
    env = {"PQTK_BACKEND": "backend:80", "PQTK_PROFILE": profile}
    container = harness.start(build_image(spec), f"refused-{spec.id}", env=env)
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert f"the server {spec.proxy} cannot limit the TLS 1.3 cipher suites" in stderr
    assert f"{spec.name}: ERROR: cannot make the group list for the profile '{profile}'" in stderr
    # It stopped before the proxy started: no self-test ran and nothing listened.
    assert "self-test" not in stderr
    assert container.stdout() == ""


# -- The control case for the old-version client ------------------------------


def test_the_old_client_can_offer_tls10_and_tls11(harness: Harness) -> None:
    """Without this, a refusal in the tests above proves nothing."""
    harness.legacy_server("oldserver")
    for version, name in (("-tls1", "TLSv1"), ("-tls1_1", "TLSv1.1")):
        out = harness.legacy_client("oldserver", 4433, version)
        assert re.search(rf"Protocol\s*:\s*{re.escape(name)}\s*$", out, re.MULTILINE), out
        assert "Cipher is (NONE)" not in out, out
