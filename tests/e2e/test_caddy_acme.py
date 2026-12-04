"""`pqtk-caddy` with `PQTK_ACME=on` (IMG-R27). The CA is Pebble, on the test network.

Pebble sends the HTTP-01 request to port 5002 of the domain, so the image
listens there for the challenge. The domain is the network alias of the container.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import CADDY, IMAGES, ImageSpec
from pqtk_harness.versions import pinned

PORT = 8443
DOMAIN = "caddy-acme.test"
MINICA = "pebble-minica.pem"
ROOT = "pebble-root.pem"


@pytest.fixture(scope="module")
def pebble(harness: Harness, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Container]:
    """Start Pebble. Put two certificates in the volume: the CA of Pebble's own
    API, and the root that signs the certificates that Pebble issues."""
    env = {"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0"}
    container = harness.start(pinned("PEBBLE_IMAGE"), "pebble", certs=False, env=env)
    local: Path = tmp_path_factory.mktemp("pebble") / MINICA
    docker("cp", f"{container.name}:/test/certs/pebble.minica.pem", str(local))
    harness.write_cert_file(MINICA, local.read_text())
    script = (
        "for i in $(seq 60); do curl -sfk https://pebble:15000/roots/0 && exit 0; sleep 0.5; done;"
        " exit 1"
    )
    root = docker(
        "run", "--rm", "--network", harness.network, harness.toolbox_image, "sh", "-c", script
    ).stdout  # fmt: skip
    assert "BEGIN CERTIFICATE" in root
    harness.write_cert_file(ROOT, root)
    yield container


def acme_env(**more: str) -> dict[str, str]:
    return {
        "PQTK_BACKEND": "backend:80",
        "PQTK_ACME": "on",
        "PQTK_DOMAIN": DOMAIN,
        "PQTK_ACME_EMAIL": f"ops@{DOMAIN}",
        "PQTK_ACME_SERVER": "https://pebble:14000/dir",
        "PQTK_ACME_CA_ROOT": f"/certs/{MINICA}",
        "PQTK_ACME_HTTP_PORT": "5002",
        **more,
    }


@pytest.fixture(scope="module")
def caddy(
    harness: Harness, backend: Container, pebble: Container, build_image: Callable[[ImageSpec], str]
) -> Iterator[Container]:
    volume = harness.make_volume("caddy-acme")
    container = harness.start(
        build_image(CADDY), DOMAIN, env=acme_env(), docker_args=["-v", f"{volume}:/acme"]
    )
    container.wait_for_stderr("self-test PASS", timeout=150)
    yield container


def test_caddy_obtains_a_certificate_and_passes_the_self_test(caddy: Container) -> None:
    stderr = caddy.stderr()
    assert "pqtk-caddy: self-test PASS: Caddy" in stderr, stderr
    assert "group X25519MLKEM768" in stderr
    assert f"ACME is ON: caddy obtains the certificate for {DOMAIN}" in stderr
    # The ACME key is P-384. Pebble signs with SHA-256, so the certificate is weak,
    # and the image says so.
    assert "limit: the certificate is weak (key: ECDSA P-384, 384 bits" in stderr
    assert "is not a volume" not in stderr


def test_the_certificate_chain_validates_against_the_ca_root(
    harness: Harness, caddy: Container
) -> None:
    args = ["check", f"{DOMAIN}:{PORT}", "--profile", "compat", "--allow-aes128-tls13", "--json"]
    verify = ["--verify-cert", "--ca-file", f"/certs/{ROOT}"]
    run = harness.probe(*args, *verify, certs=True)
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["pass"] is True
    second = harness.openssl_client(DOMAIN, PORT)
    assert second.negotiated_group == "X25519MLKEM768"
    # Another trust root fails: the validation is real.
    wrong = harness.probe(*args, "--verify-cert", "--ca-file", "/certs/tls.crt", certs=True)
    assert wrong.exit_code != 0
    assert wrong.json["pass"] is False


def test_a_request_passes_and_the_log_line_matches_the_schema(
    harness: Harness, caddy: Container
) -> None:
    assert harness.curl(f"https://{DOMAIN}:{PORT}/acme-request").status == 404
    assert caddy.log_line_for("/acme-request")["tls_group"] is None


def test_with_no_ca_the_container_stops_after_the_wait(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> None:
    env = acme_env(PQTK_ACME_SERVER="https://no-such-ca.invalid/dir", PQTK_ACME_WAIT="8")
    container = harness.start(build_image(CADDY), "caddy-noca", env=env)
    assert container.wait(timeout=90) == 1
    stderr = container.stderr()
    assert "self-test FAILED" in stderr
    assert "caddy served no certificate for caddy-acme.test in 8 seconds" in stderr
    # This container has no volume at the ACME directory, and the image says so.
    assert "limit: the ACME directory /acme is not a volume" in stderr
    assert "self-test PASS" not in stderr


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"PQTK_DOMAIN": ""}, "PQTK_ACME=on needs PQTK_DOMAIN"),
        ({"PQTK_ACME_EMAIL": ""}, "PQTK_ACME=on needs PQTK_ACME_EMAIL"),
        ({"PQTK_DOMAIN": "a b"}, "PQTK_DOMAIN has a character that is not permitted"),
        ({"PQTK_ACME_DIR": "/proc/none"}, "cannot write to the ACME directory /proc/none"),
        ({"PQTK_ACME_CA_ROOT": "/certs/none.pem"}, "cannot read the ACME trust root"),
        ({"PQTK_ACME_HTTP_PORT": "80"}, "PQTK_ACME_HTTP_PORT must be from 1025 to 65535"),
        ({"PQTK_ACME_WAIT": "soon"}, "PQTK_ACME_WAIT must be a number of seconds"),
        ({"PQTK_ACME": "yes"}, "PQTK_ACME must be one of: on off"),
    ],
    ids=["domain", "email", "inject", "dir", "root", "port", "wait", "value"],
)
def test_a_bad_acme_setting_stops_the_container(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    change: dict[str, str],
    reason: str,
) -> None:
    container = harness.start(build_image(CADDY), "caddy-bad", env=acme_env(**change))
    try:
        assert container.wait(timeout=60) == 1
        stderr = container.stderr()
        assert reason in stderr, stderr
        assert "self-test" not in stderr
    finally:
        subprocess.run(["docker", "rm", "-f", container.name], capture_output=True, check=False)


@pytest.mark.parametrize("spec", [s for s in IMAGES if s.proxy != "caddy"], ids=lambda s: s.id)
def test_the_other_images_refuse_acme(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str], spec: ImageSpec
) -> None:
    container = harness.start(build_image(spec), f"acme-{spec.id}", env=acme_env())
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert f"PQTK_ACME=on is not available in {spec.name}" in stderr
    assert "self-test" not in stderr
