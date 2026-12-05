"""Each image README states the known limits (IMG-R15, plan M3.12).

The sentences come from specs/00-context.md section 7 and from the per-proxy
limits in specs/01-pq-proxy-images.md. A README that loses one fails here.
"""

from __future__ import annotations

import pytest

from pqtk_harness.images import FIPS_IMAGES, FIPS_MODULE, IMAGES, ImageSpec
from pqtk_harness.versions import REPO_ROOT

# One phrase per known limit of specs/00-context.md section 7.
KNOWN_LIMITS = [
    "It does not protect authentication",
    "client-to-proxy hop only",
    "Those connections have no PQ protection",
    "Hybrid handshakes are larger",
    "does not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard",
    "A classical certificate can be forged",
    "A classical certificate is the weakest part of a PQ connection",
    "no protection against an attack on classical key exchange",
    "The default profile is `pq-required`",
    "Rotate such secrets",
]
EVERY_IMAGE = [
    "Session tickets and session resumption follow the",
    "The self-test proves the local listener only",
    "runs as uid 101",
    "The port has no TLS and no login",
    "accepts every certificate",
    "The startup self-test does not test this hop",
    "A weak certificate",
]
AES128_LIMIT = "accepts `TLS_AES_128_GCM_SHA256` in TLS 1.3, and no setting changes that"
NO_GROUP_IN_LOG = "cannot log the negotiated group"
NO_CNSA = "The `cnsa` profile is not available"
NO_STREAM = "No stream mode"
NO_RELOAD = "No reload"
ACME_SECTION = "## ACME"
FORBIDDEN = ["quantum safe", "quantum-safe", "quantum proof", "quantum-proof", "unbreakable"]


def readme(spec: ImageSpec) -> str:
    return (REPO_ROOT / "images" / spec.proxy / "README.md").read_text()


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_the_readme_states_every_known_limit(spec: ImageSpec) -> None:
    text = readme(spec)
    for phrase in KNOWN_LIMITS + EVERY_IMAGE:
        assert phrase in text, f"images/{spec.proxy}/README.md does not say: {phrase}"


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_the_readme_states_the_limits_of_its_proxy(spec: ImageSpec) -> None:
    text = readme(spec)
    assert (AES128_LIMIT in text) == (not spec.limits_tls13_ciphers)
    assert (NO_GROUP_IN_LOG in text) == (not spec.logs_group)
    assert (NO_CNSA in text) == ("cnsa" not in spec.profiles)
    assert (NO_STREAM in text) == ("tcp" not in spec.modes)
    assert (NO_RELOAD in text) == (not spec.reload)
    assert (ACME_SECTION in text) == (spec.proxy == "caddy")
    assert "unix:/absolute/path" in text


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_the_readme_makes_no_claim_that_the_image_cannot_keep(spec: ImageSpec) -> None:
    text = readme(spec).lower()
    for phrase in FORBIDDEN:
        assert phrase not in text
    assert "not a compliance claim" in text


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_each_image_has_a_compose_example(spec: ImageSpec) -> None:
    """IMG-R14."""
    compose = REPO_ROOT / "images" / spec.proxy / "compose.yaml"
    assert compose.is_file()
    assert f"target: {spec.proxy}" in compose.read_text()
    assert f"images/{spec.proxy}/compose.yaml" in readme(spec)


FIPS_CLAIM = (
    "**This image is not FIPS 140-3 validated.** It holds the OpenSSL FIPS Provider 3.5.9, "
    "built from the source of CMVP certificate 5586, and the provider runs in FIPS mode. "
    "The certificate does not list this environment (Debian 13, a container)."
)
FIPS_LIMITS = [
    "A group list with standalone `X25519` or `X448` stops the container",
    "The module has no ChaCha20-Poly1305",
    "It is not the FIPS module",
    "A fix in a later OpenSSL release does not reach the module",
    "it is not a compliance claim",
]
FIPS_FORBIDDEN = ["fips compliant", "fips certified", "fips-compliant", "fips approved image"]


@pytest.mark.parametrize("spec", FIPS_IMAGES, ids=lambda spec: spec.id)
def test_the_readme_of_a_fips_variant_states_the_claim_and_no_more(spec: ImageSpec) -> None:
    """IMG-R35 (plan M7.4)."""
    text = readme(spec)
    assert FIPS_MODULE in text
    assert FIPS_CLAIM in text
    assert f"--target {spec.target}" in text
    for phrase in FIPS_LIMITS:
        assert phrase in text, f"images/{spec.proxy}/README.md does not say: {phrase}"
    lower = text.lower()
    for phrase in FIPS_FORBIDDEN:
        assert phrase not in lower
    # Each sentence with "validated" about the image says "not".
    for line in text.splitlines():
        if "validated" in line and "image" in line.lower():
            assert "not FIPS 140-3 validated" in line, line


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_only_nginx_and_haproxy_describe_a_fips_variant(spec: ImageSpec) -> None:
    has_variant = spec.proxy in {fips.proxy for fips in FIPS_IMAGES}
    assert ("## The FIPS variant" in readme(spec)) == has_variant
