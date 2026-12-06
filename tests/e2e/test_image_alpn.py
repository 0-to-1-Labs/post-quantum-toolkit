"""ALPN in the proxy images (IMG-R43, IMG-R44).

The http mode offers HTTP/2 and HTTP/1.1. The tcp mode offers the protocols of
`PQTK_ALPN`, for a client that needs one. Each proof is a real handshake.
"""

from __future__ import annotations

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import ImageSpec
from pqtk_harness.versions import pinned
from tests.e2e.test_image_features import BANNER_CONF

PORT = 8443
HYBRID = "X25519MLKEM768"


def alpn(harness: Harness, host: str, *offer: str) -> str:
    """The full output of one `openssl s_client` handshake that offers ALPN protocols.

    The full form has the line "ALPN protocol: <name>" or "No ALPN negotiated".
    """
    option = f"-alpn {','.join(offer)}" if offer else ""
    return docker(
        "run", "--rm", "--network", harness.network, harness.toolbox_image, "sh", "-c",
        f"openssl s_client -connect {host}:{PORT} {option} </dev/null 2>&1",
        check=False,
    ).stdout  # fmt: skip


def test_the_http_mode_offers_http2_and_http11(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """IMG-R43: each image, by ALPN. The backend gets the request in each case."""
    host = f"h2-{spec.id}"
    container = harness.start_proxy(
        image, host, {"PQTK_BACKEND": "backend:80", "PQTK_SERVICE": host}
    )
    assert "ALPN protocol: h2" in alpn(harness, host, "h2", "http/1.1")
    assert "ALPN protocol: http/1.1" in alpn(harness, host, "http/1.1")
    two = harness.curl(f"https://{host}:{PORT}/over-h2", "--http2", "-o", "/dev/null",
                       "-w", "%{http_version}\n%{http_code}")  # fmt: skip
    assert (two.body, two.status) == ("2", 404), two
    one = harness.curl(f"https://{host}:{PORT}/over-h1", "--http1.1", "-o", "/dev/null",
                       "-w", "%{http_version}\n%{http_code}")  # fmt: skip
    assert (one.body, one.status) == ("1.1", 404), one
    # The key exchange is as before, and the log has the request of each protocol.
    assert harness.openssl_client(host, PORT, args=["-alpn", "h2"]).negotiated_group == HYBRID
    for path in ("/over-h2", "/over-h1"):
        assert container.log_line_for(path)["status"] == 404
    docker("rm", "-f", container.name)


def tcp_server(harness: Harness, spec: ImageSpec, image: str, name: str, **env: str) -> Container:
    backend = f"banner-{name}-{spec.id}"
    harness.start(pinned("NGINX_IMAGE"), backend, certs=False,
                  files={"/etc/nginx/nginx.conf": BANNER_CONF})  # fmt: skip
    host = f"{name}-{spec.id}"
    return harness.start_proxy(
        image,
        host,
        {"PQTK_BACKEND": f"{backend}:7000", "PQTK_MODE": "tcp", "PQTK_SERVICE": host, **env},
    )


def test_the_tcp_mode_offers_the_protocols_of_pqtk_alpn(
    harness: Harness, spec: ImageSpec, image: str
) -> None:
    """IMG-R44."""
    if "tcp" not in spec.modes:
        pytest.skip("this image has no tcp mode")
    container = tcp_server(harness, spec, image, "alpn", PQTK_ALPN="postgresql,other-protocol")
    host = container.alias
    assert "ALPN protocol: postgresql" in alpn(harness, host, "postgresql")
    assert "ALPN protocol: other-protocol" in alpn(harness, host, "h2", "other-protocol")
    # A client that offers only protocols that the server does not have: nginx ends the
    # handshake with the alert "no application protocol"; HAProxy completes it and names
    # no protocol (tested 2026-12-06). No proxy names a protocol that the client did not offer.
    other = alpn(harness, host, "h2")
    assert "ALPN protocol:" not in other, other
    if spec.proxy == "nginx":
        assert "no application protocol" in other, other
    else:
        assert "No ALPN negotiated" in other, other
    # A client that offers no ALPN protocol connects as before.
    assert harness.openssl_client(host, PORT).negotiated_group == HYBRID
    assert "self-test PASS" in container.stderr()
    docker("rm", "-f", container.name)


def test_the_tcp_mode_with_no_pqtk_alpn_names_no_protocol(
    harness: Harness, spec: ImageSpec, image: str
) -> None:
    if "tcp" not in spec.modes:
        pytest.skip("this image has no tcp mode")
    container = tcp_server(harness, spec, image, "noalpn")
    out = alpn(harness, container.alias, "postgresql")
    assert "No ALPN negotiated" in out and "ALPN protocol:" not in out
    docker("rm", "-f", container.name)


@pytest.mark.parametrize(
    ("env", "reason"),
    [
        ({"PQTK_ALPN": "postgresql"}, "PQTK_ALPN is for PQTK_MODE=tcp only."),
        (
            {"PQTK_ALPN": "post gresql", "PQTK_MODE": "tcp"},
            "PQTK_ALPN must be a list of protocol names",
        ),
        ({"PQTK_ALPN": "a,,b", "PQTK_MODE": "tcp"}, "PQTK_ALPN must be a list of protocol names"),
    ],
    ids=["http-mode", "a-space", "an-empty-name"],
)
def test_a_bad_alpn_setting_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, env: dict[str, str], reason: str
) -> None:
    if env.get("PQTK_MODE") == "tcp" and "tcp" not in spec.modes:
        pytest.skip("this image has no tcp mode")
    container = harness.start(
        image, f"alpnbad-{spec.id}", env={"PQTK_BACKEND": "backend:80", **env}
    )
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert reason in stderr, stderr
    assert "self-test" not in stderr
    docker("rm", "-f", container.name)
