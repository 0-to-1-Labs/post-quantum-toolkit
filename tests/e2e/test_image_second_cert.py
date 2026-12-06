"""Spec 08, Part 3 (plan pki-part-3.md, tasks P3.2 and P3.3): two certificates on one
listener, with the settings PQTK_SECOND_CERT and PQTK_SECOND_KEY (IMG-R40 to IMG-R42).

One certificate has an ML-DSA key and the other a classical key. The self-test proves
both with two handshakes. The log field `tls_cert_sig` is true for each connection,
or it is absent (pqtk-caddy and pqtk-envoy).
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import CADDY, ENVOY, HAPROXY, NGINX, ImageSpec

PORT = 8443
DUAL = [NGINX, HAPROXY, CADDY, ENVOY]
CLASSICAL_OFFER = "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"
# The proxies that give the classical certificate to a client with both kinds (UG-17).
PREFERS_CLASSICAL = {"haproxy", "envoy"}
# The proxies that can log which certificate a connection got.
LOGS_THE_CERTIFICATE = {"nginx", "haproxy"}
PQ_SIG, CLASSICAL_SIG = "ML-DSA-65", "ecdsa-with-SHA384"


def dual_env(harness: Harness, host: str, *, classical_first: bool = False) -> dict[str, str]:
    """Make an ML-DSA chain and a classical chain for ``host``. Return the proxy settings."""
    harness.make_pki(host, "mldsa", host)
    harness.make_pki(f"{host}-ec", "classical", host)
    first, second = (f"{host}-ec", host) if classical_first else (host, f"{host}-ec")
    return {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{first}.crt",
        "PQTK_KEY": f"/certs/{first}.key",
        "PQTK_SECOND_CERT": f"/certs/{second}.crt",
        "PQTK_SECOND_KEY": f"/certs/{second}.key",
    }


def key_class(harness: Harness, host: str, signature_class: str | None) -> str | None:
    """The key class of the certificate that the probe got with one class of offer."""
    more = ["--signature-class", signature_class] if signature_class else []
    result = harness.probe("tls", f"{host}:{PORT}", "--json", *more).json
    return str(result["cert_key_class"]) if result["ok"] else None


@pytest.mark.parametrize("classical_first", [False, True], ids=["pq-first", "classical-first"])
@pytest.mark.parametrize("spec", DUAL, ids=lambda spec: spec.id)
def test_the_listener_serves_both_certificates_and_the_log_is_true(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    spec: ImageSpec,
    classical_first: bool,
) -> None:
    """IMG-R40, IMG-R41, PKI-R6, and Validation 3 of spec 08."""
    host = f"two-{spec.id}-{'c' if classical_first else 'p'}"
    env = dual_env(harness, host, classical_first=classical_first)
    proxy = harness.start_proxy(build_image(spec), host, env)
    stderr = proxy.stderr()
    assert "self-test PASS" in stderr
    assert "limit: this listener has two certificates" in stderr
    assert ("gives the classical certificate also" in stderr) == (spec.proxy in PREFERS_CLASSICAL)
    assert ("has no tls_cert_sig field" in stderr) == (spec.proxy not in LOGS_THE_CERTIFICATE)

    # An old client and a new client, each with the root of its chain only.
    old = harness.openssl_verified_client(
        host, PORT, f"{host}-ec", sigalgs=CLASSICAL_OFFER, server_name=host
    )
    assert old.ok
    assert "ecdsa_secp384r1_sha384" in old.raw
    new = harness.openssl_verified_client(host, PORT, host, sigalgs="mldsa65", server_name=host)
    assert new.ok
    assert "mldsa65" in new.raw
    # The probe, a second and independent client (PRB-R24).
    assert key_class(harness, host, "pq") == "pq"
    assert key_class(harness, host, "classical") == "classical"
    both = "classical" if spec.proxy in PREFERS_CLASSICAL else "pq"
    assert key_class(harness, host, None) == both

    # The log line of each connection names the certificate that the connection got.
    for path, offer, signature in (
        ("/old", "ecdsa_secp384r1_sha384", CLASSICAL_SIG),
        ("/new", "mldsa65", PQ_SIG),
    ):
        assert harness.curl(f"https://{host}:{PORT}{path}", "--sigalgs", offer).status == 404
        line = proxy.log_line_for(path)
        if spec.proxy in LOGS_THE_CERTIFICATE:
            assert line["tls_cert_sig"] == signature
        else:
            assert "tls_cert_sig" not in line


@pytest.mark.parametrize("spec", [NGINX, HAPROXY], ids=lambda spec: spec.id)
def test_the_log_is_true_in_tcp_mode_and_after_a_reload(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    spec: ImageSpec,
) -> None:
    host = f"twotcp-{spec.id}"
    env = dual_env(harness, host) | {"PQTK_MODE": "tcp"}
    proxy = harness.start_proxy(build_image(spec), host, env)
    docker("kill", "-s", "HUP", proxy.name)
    proxy.wait_for_stderr("self-test PASS after the reload")
    for offer, signature in (("ecdsa_secp384r1_sha384", CLASSICAL_SIG), ("mldsa65", PQ_SIG)):
        before = len(proxy.access_log())
        assert harness.curl(f"https://{host}:{PORT}/", "--sigalgs", offer).status == 200
        deadline = time.monotonic() + 15
        while len(proxy.access_log()) <= before and time.monotonic() < deadline:
            time.sleep(0.25)
        assert proxy.access_log()[-1]["tls_cert_sig"] == signature


def test_nginx_writes_no_wrong_value_for_a_resumed_session(
    harness: Harness, backend: Container, nginx_image: str
) -> None:
    """A resumed session has no new signature. The field must be absent, not wrong."""
    host = "two-resume"
    proxy = harness.start_proxy(nginx_image, host, dual_env(harness, host))
    request = "printf 'GET %s HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n'"
    script = (
        f'req() {{ {request} "$1"; sleep 1; }}; '
        f"req /first | openssl s_client -connect {host}:{PORT} -sigalgs mldsa65 "
        "-sess_out /tmp/sess -quiet >/dev/null 2>&1; "
        f"req /again | openssl s_client -connect {host}:{PORT} -sigalgs mldsa65 "
        "-sess_in /tmp/sess 2>&1 | grep -c -E '^Reused, '"
    )
    out = docker(
        "run", "--rm", "--network", harness.network, harness.toolbox_image, "sh", "-c", script,
        check=False,
    ).stdout  # fmt: skip
    assert out.strip().endswith("1"), out
    assert proxy.log_line_for("/first")["tls_cert_sig"] == PQ_SIG
    # nginx 1.31.10: a resumed session has no signature scheme, so the line has no field.
    assert "tls_cert_sig" not in proxy.log_line_for("/again")


BAD: dict[str, tuple[Callable[[str], dict[str, str]], str]] = {
    "two PQ certificates": (
        lambda host: {
            "PQTK_SECOND_CERT": f"/certs/{host}-b.crt",
            "PQTK_SECOND_KEY": f"/certs/{host}-b.key",
        },
        "one key must be PQ (ML-DSA) and the other classical",
    ),
    "the certificate with no key": (
        lambda host: {"PQTK_SECOND_CERT": f"/certs/{host}-b.crt"},
        "PQTK_SECOND_CERT and PQTK_SECOND_KEY go together",
    ),
    "a file that does not exist": (
        lambda host: {"PQTK_SECOND_CERT": "/certs/none.crt", "PQTK_SECOND_KEY": "/certs/none.key"},
        "cannot read the certificate file /certs/none.crt",
    ),
}


@pytest.mark.parametrize("case", list(BAD))
@pytest.mark.parametrize("spec", DUAL, ids=lambda spec: spec.id)
def test_a_wrong_second_certificate_stops_the_container(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    spec: ImageSpec,
    case: str,
) -> None:
    """IMG-R42: fail closed, with a reason."""
    host = f"bad-{spec.id}-{list(BAD).index(case)}"
    harness.make_pki(host, "mldsa", host)
    harness.make_pki(f"{host}-b", "mldsa", host)
    more, reason = BAD[case]
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    } | more(host)
    container = harness.start(build_image(spec), host, env=env)
    assert container.wait() != 0
    assert reason in container.stderr()


def test_the_setting_cannot_work_with_acme(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> None:
    """IMG-R42: with PQTK_ACME=on the proxy has no certificate file."""
    host = "two-acme"
    env = dual_env(harness, host) | {
        "PQTK_ACME": "on",
        "PQTK_DOMAIN": "a.test",
        "PQTK_ACME_EMAIL": "ops@a.test",
    }
    container = harness.start(build_image(CADDY), host, env=env)
    assert container.wait() != 0
    assert "PQTK_SECOND_CERT cannot work with PQTK_ACME=on" in container.stderr()


def test_the_probe_with_one_class_fails_against_a_server_of_the_other_class(
    harness: Harness, backend: Container, nginx_image: str
) -> None:
    """PRB-R24: the option limits the offer, so a server with no such certificate refuses."""
    host = "one-class"
    harness.make_pki(host, "mldsa", host)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
    }
    harness.start_proxy(nginx_image, host, env)
    assert key_class(harness, host, "pq") == "pq"
    assert key_class(harness, host, "classical") is None
