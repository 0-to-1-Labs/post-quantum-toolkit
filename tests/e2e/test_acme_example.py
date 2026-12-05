"""The ACME sidecar example of pqtk-nginx (IMG-R21, plan M3.15).

The CA is Pebble, in the same Compose project. The test proves three things:
the sidecar obtains a certificate, pqtk-nginx starts with it and passes a check
with chain validation, and a renewal reloads pqtk-nginx with the new certificate.
"""

from __future__ import annotations

import os
import socket
import time
import uuid
from collections.abc import Iterator

import pytest

from pqtk_harness import names
from pqtk_harness.harness import compose, docker
from pqtk_harness.schema import validate_probe_result
from pqtk_harness.versions import REPO_ROOT, pinned

EXAMPLE = REPO_ROOT / "images" / "nginx" / "compose.acme.yaml"
OVERRIDE = REPO_ROOT / "tests" / "e2e" / "acme" / "compose.pebble.yaml"
DOMAIN = "pqtk-example.test"
SERVICE = "pqtk-nginx"


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class Acme:
    def __init__(self, project: str) -> None:
        self.project = project
        self.network = f"{project}_default"
        self.roots = f"{project}_roots"

    def compose(self, *args: str, check: bool = True) -> str:
        return compose(
            "-f", str(EXAMPLE), "-f", str(OVERRIDE), "-p", self.project, *args, check=check
        )

    def logs(self, service: str = SERVICE) -> str:
        return self.compose("logs", "--no-log-prefix", service)

    def toolbox(self, script: str, *docker_args: str, stdin: str = "") -> str:
        return docker(
            "run", "--rm", "-i", "--network", self.network, *docker_args,
            pinned("NGINX_IMAGE"), "sh", "-c", script,
            stdin=stdin,
        ).stdout  # fmt: skip

    def fingerprint(self) -> str:
        return self.toolbox(
            f"openssl s_client -connect {SERVICE}:8443 -servername {DOMAIN} </dev/null 2>/dev/null"
            " | openssl x509 -noout -fingerprint -sha256"
        ).strip()

    def wait_for(self, text: str, service: str = SERVICE, timeout: float = 90) -> None:
        deadline = time.monotonic() + timeout
        while text not in self.logs(service):
            if time.monotonic() > deadline:
                raise TimeoutError(f"no {text!r} in the log of {service}:\n{self.logs(service)}")
            time.sleep(0.5)


@pytest.fixture(scope="module")
def acme(nginx_image: str) -> Iterator[Acme]:
    active = Acme(f"{names.PREFIX}t-{uuid.uuid4().hex[:8]}")
    settings = {
        "PQTK_DOMAIN": DOMAIN,
        "PQTK_ACME_EMAIL": f"ops@{DOMAIN}",
        "PQTK_ACME_SERVER": "https://pebble:14000/dir",
        "PQTK_ACME_INTERVAL": "5",
        "PQTK_ACME_HTTP_PORT": str(free_port()),
        "PQTK_EXAMPLE_PORT": str(free_port()),
    }
    os.environ.update(settings)
    try:
        # Pebble first: the sidecar needs the ACME directory at its first step.
        active.compose("up", "-d", "--no-build", "pebble")
        active.toolbox(
            "for i in $(seq 60); do curl -sk -o /dev/null https://pebble:14000/dir && exit 0;"
            " sleep 0.5; done; exit 1"
        )
        active.compose("up", "-d", "--no-build")
        active.wait_for("self-test")
        yield active
    finally:
        active.compose("down", "-v", "--remove-orphans", check=False)
        docker("volume", "rm", active.roots, check=False)
        for key in settings:
            os.environ.pop(key, None)


def test_the_sidecar_obtains_a_certificate_and_pqtk_nginx_starts(acme: Acme) -> None:
    init = acme.logs("acme-init")
    assert f"acme: installed a new certificate for {DOMAIN}" in init
    lines = [line for line in acme.logs().splitlines() if "self-test PASS:" in line]
    assert len(lines) == 1, acme.logs()
    assert "profile pq-required, group X25519MLKEM768" in lines[0]


def test_the_probe_passes_with_chain_validation(acme: Acme, probe_image: str) -> None:
    """`--verify-cert` against the root of the test CA, with the domain as the server name."""
    root = acme.toolbox("curl -sk https://pebble:15000/roots/0")
    assert "BEGIN CERTIFICATE" in root
    docker("volume", "create", acme.roots)
    acme.toolbox("cat > /roots/root.pem", "-v", f"{acme.roots}:/roots", stdin=root)
    run = docker(
        "run", "--rm", "--network", acme.network, "-v", f"{acme.roots}:/roots:ro", probe_image,
        "check", f"{SERVICE}:8443", "--profile", "pq-required", "--json",
        "--verify-cert", "--ca-file", "/roots/root.pem", "--sni", DOMAIN,
        check=False,
    )  # fmt: skip
    assert run.returncode == 0, run.stdout
    import json

    result = json.loads(run.stdout)
    validate_probe_result(result)
    assert result["pass"] is True
    # The same check with the wrong name fails: the chain validation is real.
    wrong = docker(
        "run", "--rm", "--network", acme.network, "-v", f"{acme.roots}:/roots:ro", probe_image,
        "check", f"{SERVICE}:8443", "--profile", "pq-required",
        "--verify-cert", "--ca-file", "/roots/root.pem", "--sni", "other.test",
        check=False,
    )  # fmt: skip
    assert wrong.returncode == 2, wrong.stdout


def test_the_certificate_has_a_p384_key(acme: Acme) -> None:
    text = acme.toolbox(
        f"openssl s_client -connect {SERVICE}:8443 -servername {DOMAIN} </dev/null 2>/dev/null"
        " | openssl x509 -noout -text"
    )
    assert "ASN1 OID: secp384r1" in text
    assert f"DNS:{DOMAIN}" in text


def test_a_renewal_reloads_pqtk_nginx_with_the_new_certificate(acme: Acme) -> None:
    before = acme.fingerprint()
    assert "Fingerprint=" in before
    acme.wait_for("sent SIGHUP to the proxy", service="acme-renew")
    acme.wait_for("self-test PASS after the reload")
    deadline = time.monotonic() + 30
    while acme.fingerprint() == before:
        assert time.monotonic() < deadline, "pqtk-nginx still serves the old certificate"
        time.sleep(0.5)
    assert "self-test FAILED" not in acme.logs()
    state = acme.compose("ps", "--format", "{{.Service}} {{.State}}")
    assert f"{SERVICE} running" in state, state
