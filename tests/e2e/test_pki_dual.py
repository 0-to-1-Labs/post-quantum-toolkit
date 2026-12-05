"""Spec 08, Part 1 (plan pki-part-1.md, task P1.7): the facts for the dual-chain transition.

Two certificates on one listener, a classical one and an ML-DSA one (open question 1
of spec 08), and one issuing CA with two certificates (fact 7 of the plan).
The images have no setting for a second certificate yet. Each test puts it into the
template of the image, as a user can with `PQTK_CONFIG`. Caddy is not tested here.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import CERT_DIR, docker
from pqtk_harness.images import ENVOY, HAPROXY, NGINX, ImageSpec
from pqtk_harness.versions import REPO_ROOT

PORT = 8443
SIGNATURE = re.compile(r"(?:Peer signature|Signature) type: (\S+)")
CLASSICAL_ONLY = "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"
ECDSA = "ecdsa_secp384r1_sha384"
MLDSA = "mldsa65"
# The certificate that a client with both kinds of signature algorithm gets from each
# proxy (T, 2026-12-05). `openssl s_client` 3.5.9 puts ML-DSA first in its offer.
# HAProxy 3.3.19 takes its ECDSA certificate when the client offers an ECDSA signature
# algorithm; the order is in its source (`ssl_sock_choose_sni_ctx`). UG-17.
BOTH_CAPABLE_GETS = {"nginx": MLDSA, "haproxy": ECDSA, "envoy": ECDSA}


HAPROXY_DEFAULT_CRT = 'ssl default-crt "@pqtk/main" default-crt "@pqtk/second"'
HAPROXY_TWO_CRT = 'ssl crt "@pqtk/main" crt "@pqtk/second"'


def with_second_certificate(
    spec: ImageSpec, cert: str, key: str, haproxy_bind: str | None = None
) -> tuple[str, str]:
    """The template of an image with one more certificate. Return its name and its text."""
    if spec.proxy == "nginx":
        name = "nginx.conf.template"
        old = "        ssl_certificate ${PQTK_CERT};\n        ssl_certificate_key ${PQTK_KEY};\n"
        new = old + f"        ssl_certificate {cert};\n        ssl_certificate_key {key};\n"
    elif spec.proxy == "haproxy":
        name = "haproxy.cfg.template"
        old = '    load crt "${PQTK_CERT}" key "${PQTK_KEY}" alias "main"\n'
        new = old + f'    load crt "{cert}" key "{key}" alias "second"\n'
    else:
        name = "envoy.yaml.template"
        old = (
            "                  - certificate_chain: { filename: ${PQTK_CERT} }\n"
            "                    private_key: { filename: ${PQTK_KEY} }\n"
        )
        new = old + (
            f"                  - certificate_chain: {{ filename: {cert} }}\n"
            f"                    private_key: {{ filename: {key} }}\n"
        )
    text = (REPO_ROOT / "images" / spec.proxy / name).read_text()
    assert old in text, f"the template of {spec.id} changed"
    text = text.replace(old, new)
    if spec.proxy == "haproxy":
        # Two `default-crt` entries: HAProxy then selects by algorithm also for a client
        # with no server name. With two `crt` entries, that client gets the first one only.
        bind = 'ssl crt "@pqtk/main"'
        assert bind in text
        text = text.replace(bind, haproxy_bind or HAPROXY_DEFAULT_CRT)
    return name, text


def signature_of(
    harness: Harness, host: str, root: str, sigalgs: str | None = None, *, sni: bool = True
) -> str | None:
    """The handshake signature type that a verified `openssl s_client` saw, or None."""
    result = harness.openssl_verified_client(
        host, PORT, root, sigalgs=sigalgs, server_name=host if sni else None
    )
    found = SIGNATURE.search(result.raw)
    return found.group(1) if result.ok and found else None


def run_client(harness: Harness, image: str, host: str, ca_file: str) -> int:
    return subprocess.run(
        ["docker", "run", "--rm", "--network", harness.network,
         "-v", f"{harness.cert_volume}:{CERT_DIR}:ro",
         "-e", f"PQTK_URL=https://{host}:{PORT}", "-e", f"PQTK_CA_FILE={CERT_DIR}/{ca_file}",
         "-e", "PQTK_REQUEST_ID=dual", image],
        capture_output=True, text=True, timeout=120, check=False,
    ).returncode  # fmt: skip


@pytest.mark.parametrize("spec", [NGINX, HAPROXY, ENVOY], ids=lambda spec: spec.id)
def test_one_listener_serves_a_classical_and_an_ml_dsa_certificate(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    tmp_path: Path,
    spec: ImageSpec,
) -> None:
    """Open question 1 of spec 08. The server selects by the client's signature algorithms."""
    host = f"dual-{spec.id}"
    harness.make_pki(host, "mldsa", host)
    harness.make_pki(f"{host}-ec", "classical", host)
    name, text = with_second_certificate(spec, f"/certs/{host}-ec.crt", f"/certs/{host}-ec.key")
    template = tmp_path / name
    template.write_text(text)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    }
    proxy = harness.start(build_image(spec), host, env=env, files={f"/etc/pqtk/{name}": template})
    proxy.wait_for_stderr("self-test PASS")
    harness.wait_tls(host, PORT)

    # A client with classical signature algorithms only gets the classical chain.
    # The same holds for a client that sends a server name and for one that sends none.
    for sni in (True, False):
        assert signature_of(harness, host, f"{host}-ec", CLASSICAL_ONLY, sni=sni) == ECDSA
        # A client with ML-DSA only gets the ML-DSA chain.
        assert signature_of(harness, host, host, MLDSA, sni=sni) == MLDSA
        # A chain is never verified with the root of the other one.
        assert signature_of(harness, host, host, CLASSICAL_ONLY, sni=sni) is None
        # A client with both: the proxy decides. A change here is a change of the proxy.
        got = MLDSA if signature_of(harness, host, host, sni=sni) == MLDSA else ECDSA
        assert got == BOTH_CAPABLE_GETS[spec.proxy]
        if got == ECDSA:
            assert signature_of(harness, host, f"{host}-ec", sni=sni) == ECDSA


def test_haproxy_with_two_crt_entries_selects_by_algorithm_for_a_known_server_name_only(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    tmp_path: Path,
) -> None:
    """The cause of the former open question 11 of spec 08 (T, 2026-12-05).
    HAProxy selects between certificates in its server name lookup. A client with no
    server name gets the first `crt` entry, whatever algorithms it offers."""
    host = "dual-haproxy-crt"
    harness.make_pki(host, "mldsa", host)
    harness.make_pki(f"{host}-ec", "classical", host)
    name, text = with_second_certificate(
        HAPROXY, f"/certs/{host}-ec.crt", f"/certs/{host}-ec.key", HAPROXY_TWO_CRT
    )
    template = tmp_path / name
    template.write_text(text)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    }
    image = build_image(HAPROXY)
    proxy = harness.start(image, host, env=env, files={f"/etc/pqtk/{name}": template})
    proxy.wait_for_stderr("self-test PASS")
    harness.wait_tls(host, PORT)
    # With the server name: selection by algorithm.
    assert signature_of(harness, host, f"{host}-ec", CLASSICAL_ONLY) == ECDSA
    assert signature_of(harness, host, host, MLDSA) == MLDSA
    # With no server name: the first entry (ML-DSA) only. The classical client fails.
    assert signature_of(harness, host, f"{host}-ec", CLASSICAL_ONLY, sni=False) is None
    assert signature_of(harness, host, host, MLDSA, sni=False) == MLDSA


@pytest.mark.parametrize("spec", [NGINX, HAPROXY], ids=lambda spec: spec.id)
def test_a_go_client_connects_again_when_the_listener_has_both_certificates(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    tmp_path: Path,
    spec: ImageSpec,
) -> None:
    """UG-14: Go 1.27.4 fails against an OpenSSL server with an ML-DSA chain only.
    With a second, classical certificate on the listener it gets that one."""
    host = f"dualgo-{spec.id}"
    harness.make_pki(host, "mldsa", host)
    harness.make_pki(f"{host}-ec", "classical", host)
    docker(
        "run", "--rm", "-v", f"{harness.cert_volume}:{CERT_DIR}", harness.toolbox_image,
        "sh", "-c",
        f"cd /certs && cat {host}-root.crt {host}-ec-root.crt > {host}-both.crt "
        f"&& chmod 0444 {host}-both.crt",
    )  # fmt: skip
    name, text = with_second_certificate(spec, f"/certs/{host}-ec.crt", f"/certs/{host}-ec.key")
    template = tmp_path / name
    template.write_text(text)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    }
    proxy = harness.start(build_image(spec), host, env=env, files={f"/etc/pqtk/{name}": template})
    proxy.wait_for_stderr("self-test PASS")
    harness.wait_tls(host, PORT)
    go = "pqtk-client-go:dev"
    docker(
        "build", "-q", "-f", str(REPO_ROOT / "clients" / "go" / "Dockerfile"),
        "-t", go, str(REPO_ROOT / "clients" / "go"), timeout=900,
    )  # fmt: skip
    # The control: with the ML-DSA root only, the client has no chain that it can verify.
    assert run_client(harness, go, host, f"{host}-root.crt") != 0
    assert run_client(harness, go, host, f"{host}-both.crt") == 0


def test_a_cross_signed_issuing_ca_serves_two_kinds_of_client(
    harness: Harness, backend: Container, nginx_image: str
) -> None:
    """Fact 7 of the plan. One issuing CA key has a certificate from an SLH-DSA root and
    one from an ML-DSA root. The server sends the leaf and both CA certificates.
    An OpenSSL client that trusts the SLH-DSA root passes, and a rustls client that
    trusts the ML-DSA root passes. The order matters for OpenSSL: it takes the first
    CA certificate of the list, so with the ML-DSA root only it fails."""
    host = "cross"
    harness.make_cross_signed(host, host)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    }
    harness.start_proxy(nginx_image, host, env)
    assert harness.openssl_verified_client(host, PORT, f"{host}-slh").ok
    assert not harness.openssl_verified_client(host, PORT, f"{host}-ml").ok
    args = ["tls", f"{host}:{PORT}", "--json", "--verify-cert", "--ca-file"]
    assert harness.probe(*args, f"/certs/{host}-ml-root.crt", certs=True).json["ok"] is True
    slh = harness.probe(*args, f"/certs/{host}-slh-root.crt", certs=True).json
    assert slh["ok"] is False
    assert "UnsupportedSignatureAlgorithm" in slh["error"]
    # The probe reads the three certificates that the server sent.
    sent = harness.probe("tls", f"{host}:{PORT}", "--json").json["cert_chain"]
    assert [cert["signature_algorithm"] for cert in sent] == [
        "ML-DSA-65",
        "SLH-DSA-SHA2-256s",
        "ML-DSA-87",
    ]
