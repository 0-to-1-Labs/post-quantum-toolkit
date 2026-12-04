"""Each image README states the known limits (IMG-R15, plan M3.12).

The sentences come from specs/00-context.md section 7 and from the per-proxy
limits in specs/01-pq-proxy-images.md. A README that loses one fails here.
"""

from __future__ import annotations

import pytest

from pqtk_harness.images import IMAGES, ImageSpec
from pqtk_harness.versions import REPO_ROOT

# One phrase per known limit of specs/00-context.md section 7.
KNOWN_LIMITS = [
    "It does not protect authentication",
    "client-to-proxy hop only",
    "Those connections have no PQ protection",
    "Hybrid handshakes are larger",
    "does not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard",
    "A classical certificate can be forged",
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
