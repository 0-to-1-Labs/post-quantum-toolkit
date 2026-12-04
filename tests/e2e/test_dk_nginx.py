"""M1.5 and M1.6: the dk-nginx image under the `compat` profile.

Covers IMG-R1, IMG-R2, IMG-R4, IMG-R5, IMG-R7, IMG-R9 (base digest), and IMG-R18.
Each group assertion uses two independent clients: the probe and `openssl s_client`.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from dk_harness import Container, Harness
from dk_harness.versions import REPO_ROOT, pinned

PORT = 8443
TEMPLATE = REPO_ROOT / "images" / "nginx" / "nginx.conf.template"
TEMPLATE_IN_IMAGE = "/etc/dk/nginx.conf.template"
HYBRID = "X25519MLKEM768"


@pytest.fixture(scope="module")
def backend(harness: Harness) -> Iterator[Container]:
    """The sample HTTP backend: the official nginx image with its default page."""
    yield harness.start(pinned("NGINX_IMAGE"), "backend", certs=False)


@pytest.fixture(scope="module")
def proxy(harness: Harness, nginx_image: str, backend: Container) -> Iterator[Container]:
    container = start_proxy(harness, nginx_image, "proxy", {"DK_BACKEND": "backend:80"})
    yield container


def start_proxy(harness: Harness, image: str, alias: str, env: dict[str, str]) -> Container:
    """Start dk-nginx and wait for the end of its startup sequence."""
    container = harness.start(image, alias, env=env)
    container.wait_for_stderr("self-test")
    harness.wait_tls(alias, PORT)
    return container


def access_log(container: Container) -> list[dict[str, Any]]:
    """Every stdout line of the image is one JSON access log object."""
    return [json.loads(line) for line in container.stdout().splitlines() if line.strip()]


def log_line_for(container: Container, path: str) -> dict[str, Any]:
    for _ in range(20):
        for entry in access_log(container):
            if entry["path"] == path:
                return entry
        time.sleep(0.25)
    raise AssertionError(f"no access log line for {path}")


# -- M1.5 ---------------------------------------------------------------------


def test_the_self_test_prints_one_status_line(proxy: Container) -> None:
    lines = [line for line in proxy.stderr().splitlines() if "self-test" in line]
    assert len(lines) == 1, lines
    assert re.fullmatch(
        r"dk-nginx: self-test PASS: nginx/\d+\.\d+\.\d+, OpenSSL 3\.5\.\d+, profile compat, "
        r"group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384",
        lines[0],
    ), lines[0]


def test_the_startup_output_names_the_classical_fallback_limit(proxy: Container) -> None:
    assert (
        "limit: classical fallback is ON (secp384r1): old clients connect with no PQ protection"
        in proxy.stderr()
    )


def test_probe_and_openssl_read_the_hybrid_group(harness: Harness, proxy: Container) -> None:
    run = harness.probe("tls", f"proxy:{PORT}", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["negotiated_group"] == HYBRID
    assert run.json["group_class"] == "hybrid"
    assert run.json["tls_version"] == "1.3"
    second = harness.openssl_client("proxy", PORT)
    assert second.ok
    assert second.negotiated_group == HYBRID
    assert second.tls_version == "TLSv1.3"


def test_check_compat_passes(harness: Harness, proxy: Container) -> None:
    run = harness.probe("check", f"proxy:{PORT}", "--profile", "compat", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["pass"] is True


def test_a_request_reaches_the_backend_and_the_log_records_the_group(
    harness: Harness, proxy: Container
) -> None:
    response = harness.curl(f"https://proxy:{PORT}/m1-hybrid-request?secret=not-logged")
    assert response.status == 404  # the backend has no such page; the answer is the backend's
    index = harness.curl(f"https://proxy:{PORT}/")
    assert index.status == 200
    assert "Welcome to nginx" in index.body
    entry = log_line_for(proxy, "/m1-hybrid-request")
    assert entry["tls_group"] == HYBRID
    assert entry["tls_version"] == "TLSv1.3"
    assert entry["tls_cipher"] == "TLS_AES_256_GCM_SHA384"
    assert entry["status"] == 404
    assert entry["client_addr"]
    assert entry["service"]
    assert "not-logged" not in json.dumps(entry)


def test_a_classical_key_share_still_gets_the_hybrid_group(
    harness: Harness, proxy: Container
) -> None:
    """IMG-R18: the client offers both and sends a key share for secp384r1 only."""
    result = harness.openssl_client("proxy", PORT, groups=f"secp384r1:{HYBRID}")
    assert result.ok
    assert result.negotiated_group == HYBRID


def test_a_classical_only_client_gets_the_fallback_group_and_the_log_says_so(
    harness: Harness, proxy: Container
) -> None:
    result = harness.openssl_client("proxy", PORT, groups="secp384r1:X25519:secp256r1")
    assert result.ok
    assert result.negotiated_group == "secp384r1"
    response = harness.curl(f"https://proxy:{PORT}/m1-classical-request", "--curves", "secp384r1")
    assert response.status == 404
    assert log_line_for(proxy, "/m1-classical-request")["tls_group"] == "secp384r1"


def test_a_client_with_256_bit_curves_only_is_refused(harness: Harness, proxy: Container) -> None:
    """The default fallback list excludes standalone X25519 and secp256r1."""
    result = harness.openssl_client("proxy", PORT, groups="X25519:secp256r1")
    assert not result.ok
    assert "alert" in result.raw


def test_a_tls12_client_gets_secp384r1(harness: Harness, proxy: Container) -> None:
    result = harness.openssl_client("proxy", PORT, tls12=True)
    assert result.ok
    assert result.tls_version == "TLSv1.2"
    assert result.negotiated_group == "secp384r1"


def test_a_client_with_aes128_only_is_refused(harness: Harness, proxy: Container) -> None:
    """IMG-R22: the image applies the profile's cipher list in TLS 1.3 and TLS 1.2."""
    tls13 = harness.openssl_client(
        "proxy", 8443, args=["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]
    )
    assert tls13.ok is False
    tls12 = harness.openssl_client(
        "proxy", 8443, args=["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"]
    )
    assert tls12.ok is False
    # A CBC suite with AES-256 is refused also. The probe cannot offer it; OpenSSL can.
    cbc = harness.openssl_client(
        "proxy", 8443, args=["-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-SHA384"]
    )
    assert cbc.ok is False
    # AES-256 and ChaCha20 work.
    chacha = harness.openssl_client(
        "proxy", 8443, args=["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]
    )
    assert chacha.cipher_suite == "TLS_CHACHA20_POLY1305_SHA256"
    check = harness.probe("check", "proxy:8443", "--profile", "compat", "--json").json
    assert check["accepts_aes128"] is False


def test_the_image_runs_as_a_non_root_user(proxy: Container) -> None:
    assert proxy.inspect("{{.Config.User}}") == "101:101"
    assert proxy.exec("id", "-u").stdout.strip() == "101"
    # No process in the container runs as root.
    uids = proxy.exec("sh", "-c", "cat /proc/[0-9]*/status | grep '^Uid:'").stdout
    assert uids.strip()
    assert all(line.split()[1] == "101" for line in uids.strip().splitlines())


def test_the_nginx_binary_is_the_official_one(harness: Harness, proxy: Container) -> None:
    """IMG-R1: the image adds files; it does not change nginx or OpenSSL."""
    stock = harness.start(pinned("NGINX_IMAGE"), "stock-compare", certs=False)
    libs = "/usr/lib/*-linux-gnu"
    script = f"sha256sum /usr/sbin/nginx {libs}/libssl.so.3 {libs}/libcrypto.so.3"
    ours = proxy.exec("sh", "-c", script).stdout
    theirs = stock.exec("sh", "-c", script).stdout
    assert ours == theirs
    assert ours.count("\n") == 3, ours


def test_stdout_holds_json_lines_only(proxy: Container) -> None:
    assert access_log(proxy)  # raises if a line is not JSON


def test_fallback_groups_replaces_the_fallback_tier_only(
    harness: Harness, nginx_image: str, backend: Container
) -> None:
    env = {"DK_BACKEND": "backend:80", "DK_FALLBACK_GROUPS": "secp521r1"}
    start_proxy(harness, nginx_image, "proxy521", env)
    assert harness.openssl_client("proxy521", PORT).negotiated_group == HYBRID
    assert harness.probe("tls", f"proxy521:{PORT}", "--json").json["negotiated_group"] == HYBRID
    classical = harness.openssl_client("proxy521", PORT, groups="secp521r1:secp384r1")
    assert classical.negotiated_group == "secp521r1"
    assert not harness.openssl_client("proxy521", PORT, groups="secp384r1").ok


def test_an_empty_fallback_list_refuses_classical_clients(
    harness: Harness, nginx_image: str, backend: Container
) -> None:
    env = {"DK_BACKEND": "backend:80", "DK_FALLBACK_GROUPS": ""}
    container = start_proxy(harness, nginx_image, "proxynofb", env)
    assert harness.openssl_client("proxynofb", PORT).negotiated_group == HYBRID
    assert not harness.openssl_client("proxynofb", PORT, groups="secp384r1:X25519:secp256r1").ok
    assert "classical fallback is ON" not in container.stderr()
    assert "self-test PASS" in container.stderr()


# -- M1.6: fail closed --------------------------------------------------------


def broken_template(tmp_path: Path, groups: str) -> Path:
    """A test override: the real template with a fixed group list in place of the profile list."""
    text = TEMPLATE.read_text()
    assert "ssl_ecdh_curve ${DK_GROUPS};" in text
    path = tmp_path / "nginx.conf.template"
    path.write_text(text.replace("ssl_ecdh_curve ${DK_GROUPS};", f"ssl_ecdh_curve {groups};"))
    return path


def test_a_group_list_with_no_hybrid_group_stops_the_container(
    harness: Harness, nginx_image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R4: the self-test sees a classical handshake; the container exits non-zero."""
    container = harness.start(
        nginx_image,
        "broken",
        env={"DK_BACKEND": "backend:80", "DK_FALLBACK_GROUPS": "secp384r1"},
        files={TEMPLATE_IN_IMAGE: broken_template(tmp_path, "secp384r1")},
    )
    exit_code = container.wait(timeout=60)
    stderr = container.stderr()
    assert exit_code == 1, stderr
    assert "self-test FAILED" in stderr
    assert "classical group secp384r1" in stderr
    assert "self-test PASS" not in stderr
    assert not container.running()


def test_a_group_list_with_no_tier_separator_stops_the_container(
    harness: Harness, nginx_image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R4 and IMG-R18: a `:` list gives a modern client the hybrid group, but it gives
    a classical handshake to a client that sends a classical key share. The self-test sees it."""
    container = harness.start(
        nginx_image,
        "onetier",
        env={"DK_BACKEND": "backend:80"},
        files={TEMPLATE_IN_IMAGE: broken_template(tmp_path, "X25519MLKEM768:secp384r1")},
    )
    exit_code = container.wait(timeout=60)
    stderr = container.stderr()
    assert exit_code == 1, stderr
    assert "self-test FAILED" in stderr
    assert "does not prefer the hybrid groups" in stderr
    assert "secp384r1" in stderr
    assert "self-test PASS" not in stderr
    assert not container.running()


def test_a_config_with_no_cipher_setting_stops_the_container(
    harness: Harness, nginx_image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R4 and IMG-R22: with the nginx default ciphers the server takes AES-128.
    The self-test sees it, and the container exits non-zero."""
    text = TEMPLATE.read_text()
    lines = [
        "        ssl_conf_command Ciphersuites ${DK_CIPHERSUITES};\n",
        "        ssl_ciphers ${DK_CIPHERS};\n",
    ]
    for line in lines:
        assert line in text
        text = text.replace(line, "")
    path = tmp_path / "nginx.conf.template"
    path.write_text(text)
    container = harness.start(
        nginx_image,
        "nociphers",
        env={"DK_BACKEND": "backend:80"},
        files={TEMPLATE_IN_IMAGE: path},
    )
    exit_code = container.wait(timeout=60)
    stderr = container.stderr()
    assert exit_code == 1, stderr
    assert "self-test FAILED" in stderr
    assert "TLS_AES_128_GCM_SHA256" in stderr
    assert "self-test PASS" not in stderr


def test_a_group_list_that_nginx_rejects_stops_the_container(
    harness: Harness, nginx_image: str, backend: Container, tmp_path: Path
) -> None:
    container = harness.start(
        nginx_image,
        "badgroup",
        env={"DK_BACKEND": "backend:80"},
        files={TEMPLATE_IN_IMAGE: broken_template(tmp_path, "NoSuchGroup")},
    )
    assert container.wait(timeout=60) == 1
    assert "nginx refused the rendered config" in container.stderr()


@pytest.mark.parametrize(
    ("alias", "env", "reason"),
    [
        ("nobackend", {}, "DK_BACKEND is not set"),
        (
            "fbhybrid",
            {"DK_BACKEND": "backend:80", "DK_FALLBACK_GROUPS": "X25519MLKEM768"},
            "the fallback list takes classical groups only",
        ),
        (
            "fbbogus",
            {"DK_BACKEND": "backend:80", "DK_FALLBACK_GROUPS": "bogus"},
            "unknown group: bogus",
        ),
        (
            "fbinject",
            {"DK_BACKEND": "backend:80", "DK_FALLBACK_GROUPS": "secp384r1; ssl_protocols TLSv1"},
            "unknown group",
        ),
        (
            "inject",
            {"DK_BACKEND": "backend:80; } server { listen 9999"},
            "DK_BACKEND has a character that is not permitted",
        ),
        (
            "pqreq",
            {"DK_BACKEND": "backend:80", "DK_PROFILE": "pq-required"},
            "is not available in this image version",
        ),
        ("lowport", {"DK_BACKEND": "backend:80", "DK_LISTEN": "443"}, "DK_LISTEN must be from"),
        ("nokey", {"DK_BACKEND": "backend:80", "DK_KEY": "/certs/none.key"}, "cannot read the key"),
        ("selftest", {"DK_BACKEND": "backend:80", "DK_SELFTEST": "no"}, "DK_SELFTEST must be"),
    ],
)
def test_a_bad_setting_stops_the_container_before_it_listens(
    harness: Harness,
    nginx_image: str,
    backend: Container,
    alias: str,
    env: dict[str, str],
    reason: str,
) -> None:
    container = harness.start(nginx_image, alias, env=env)
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert "ERROR" in stderr
    assert reason in stderr, stderr
    assert "self-test PASS" not in stderr


def test_selftest_off_says_that_there_is_no_proof(
    harness: Harness, nginx_image: str, backend: Container
) -> None:
    env = {"DK_BACKEND": "backend:80", "DK_SELFTEST": "off"}
    container = start_proxy(harness, nginx_image, "noselftest", env)
    stderr = container.stderr()
    assert "self-test is OFF" in stderr
    assert "no proof of PQ key exchange" in stderr
    assert "self-test PASS" not in stderr


def test_sigterm_stops_the_container_cleanly(
    harness: Harness, nginx_image: str, backend: Container
) -> None:
    from dk_harness.harness import docker

    container = start_proxy(harness, nginx_image, "stopme", {"DK_BACKEND": "backend:80"})
    start = time.monotonic()
    docker("stop", "-t", "20", container.name)
    assert time.monotonic() - start < 10, "the entrypoint did not forward the signal"
    assert container.inspect("{{.State.ExitCode}}") == "0"
