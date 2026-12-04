"""M1.2: the harness self-test. It also checks the facts that M1 rests on.

Facts (specs/00-context.md 4.2, 4.2.2, 4.2.3), tested again on each run:
- the pinned official nginx image negotiates X25519MLKEM768 with no group setting;
- `openssl s_client` prints two formats for the group; the harness reads both;
- nginx `$ssl_curve` logs the group by name, and only for a real HTTP request.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.versions import pinned

CONF = Path(__file__).parent / "stock-nginx.conf"


@pytest.fixture(scope="module")
def stock_nginx(harness: Harness) -> Iterator[Container]:
    container = harness.start(
        pinned("NGINX_IMAGE"), "stock", files={"/etc/nginx/conf.d/default.conf": CONF}
    )
    harness.wait_tls("stock", 443)
    yield container


def test_the_independent_client_is_openssl_3_5(harness: Harness) -> None:
    assert harness.openssl_version().startswith("OpenSSL 3.5.")


def test_stock_nginx_links_openssl_3_5(stock_nginx: Container) -> None:
    version = stock_nginx.exec("nginx", "-V").stdout
    assert "running with OpenSSL 3.5." in version or "built with OpenSSL 3.5." in version


def test_stock_nginx_negotiates_the_hybrid_group(harness: Harness, stock_nginx: Container) -> None:
    result = harness.openssl_client("stock", 443)
    assert result.ok
    assert result.negotiated_group == "X25519MLKEM768"
    assert result.tls_version == "TLSv1.3"


def test_the_harness_reads_the_classical_format(harness: Harness, stock_nginx: Container) -> None:
    ecdh = harness.openssl_client("stock", 443, groups="secp384r1")
    assert ecdh.ok
    assert ecdh.negotiated_group == "secp384r1"
    x25519 = harness.openssl_client("stock", 443, groups="X25519")
    assert x25519.ok
    assert x25519.negotiated_group == "X25519"


def test_the_harness_reads_tls12(harness: Harness, stock_nginx: Container) -> None:
    result = harness.openssl_client("stock", 443, tls12=True)
    assert result.ok
    assert result.tls_version == "TLSv1.2"
    assert result.negotiated_group is not None


def test_ssl_curve_logs_the_group_name_for_a_real_request(
    harness: Harness, stock_nginx: Container
) -> None:
    # A handshake with no HTTP request writes no log line.
    harness.openssl_client("stock", 443)
    assert "TLSv1.3" not in stock_nginx.logs()
    hybrid = harness.curl("https://stock/selftest-hybrid")
    classical = harness.curl("https://stock/selftest-classical", "--curves", "secp384r1")
    assert hybrid.status == 200
    assert classical.status == 200
    lines = stock_nginx.logs().splitlines()
    assert any("X25519MLKEM768" in line and "/selftest-hybrid" in line for line in lines)
    assert any("secp384r1" in line and "/selftest-classical" in line for line in lines)
