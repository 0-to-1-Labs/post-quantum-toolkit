"""The settings of the proxy images, and the fail-closed self-test.

Covers IMG-R4, IMG-R6, IMG-R17 (the refusal), IMG-R19, IMG-R23, and IMG-R25.
Every test runs on each of the four images: the variables have one meaning everywhere.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import ImageSpec
from pqtk_harness.versions import REPO_ROOT

PORT = 8443
HYBRID = "X25519MLKEM768"
# `compat` is an explicit choice: these tests cover the fallback and TLS 1.2 also.
BACKEND = {"PQTK_BACKEND": "backend:80", "PQTK_PROFILE": "compat"}

# The rendered config file of each image, and the template line that holds the group list.
CONF_NAME = {
    "nginx": "nginx.conf",
    "haproxy": "haproxy.cfg",
    "caddy": "Caddyfile",
    "envoy": "envoy.yaml",
}
GROUPS_LINE = {
    "nginx": ("ssl_ecdh_curve ${PQTK_GROUPS};", "ssl_ecdh_curve {};"),
    "haproxy": ("ssl-default-bind-curves ${PQTK_GROUPS}", "ssl-default-bind-curves {}"),
    "caddy": ("curves ${PQTK_GROUPS_SPACE}", "curves {}"),
    "envoy": ("ecdh_curves: [${PQTK_GROUPS_COMMA}]", "ecdh_curves: [{}]"),
}
# The spelling of secp384r1 in each config.
P384 = {"nginx": "secp384r1", "haproxy": "secp384r1", "caddy": "secp384r1", "envoy": "P-384"}


def template_path(spec: ImageSpec) -> Path:
    name = CONF_NAME[spec.proxy] + ".template"
    return REPO_ROOT / "images" / spec.proxy / name


def template_in_image(spec: ImageSpec) -> str:
    return f"/etc/pqtk/{CONF_NAME[spec.proxy]}.template"


def start_proxy(harness: Harness, image: str, alias: str, env: dict[str, str]) -> Container:
    """Start an image and wait for the end of its startup sequence."""
    return harness.start_proxy(image, alias, env, port=int(env.get("PQTK_LISTEN", PORT)))


def broken_template(spec: ImageSpec, tmp_path: Path, old: str, new: str) -> Path:
    """A test override: the real template with one line changed."""
    text = template_path(spec).read_text()
    assert text.count(old) >= 1, f"{old!r} is not in the template of {spec.id}"
    path = tmp_path / template_path(spec).name
    path.write_text(text.replace(old, new))
    return path


def with_groups(spec: ImageSpec, tmp_path: Path, groups: str) -> Path:
    """The real template with a fixed group list in place of the profile list."""
    old, new = GROUPS_LINE[spec.proxy]
    return broken_template(spec, tmp_path, old, new.format(groups))


# -- IMG-R36: the default profile ---------------------------------------------


def test_the_default_profile_is_pq_required(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """With no PQTK_PROFILE the image refuses every classical handshake."""
    host = f"default-{spec.id}"
    container = start_proxy(harness, image, host, {"PQTK_BACKEND": "backend:80"})
    stderr = container.stderr()
    assert "profile pq-required, group X25519MLKEM768" in stderr
    assert "classical fallback is ON" not in stderr
    # The output names the default and the way back, so that a refused old client has a reason.
    assert (
        f"{spec.name}: note: PQTK_PROFILE is not set. The default is pq-required: this proxy "
        "refuses every classical handshake. For old clients, set PQTK_PROFILE=compat; those "
        "connections then have no protection against an attack on classical key exchange."
    ) in stderr
    assert harness.openssl_client(host, PORT).negotiated_group == HYBRID
    assert harness.probe("tls", f"{host}:{PORT}", "--json").json["negotiated_group"] == HYBRID
    assert not harness.openssl_client(host, PORT, groups="secp384r1:X25519:secp256r1").ok
    assert not harness.openssl_client(host, PORT, groups="secp384r1", tls12=True).ok


# -- IMG-R25: the fallback list -----------------------------------------------


def test_fallback_groups_replaces_the_fallback_tier_only(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"fb521-{spec.id}"
    container = start_proxy(harness, image, host, {**BACKEND, "PQTK_FALLBACK_GROUPS": "secp521r1"})
    assert harness.openssl_client(host, PORT).negotiated_group == HYBRID
    assert harness.probe("tls", f"{host}:{PORT}", "--json").json["negotiated_group"] == HYBRID
    classical = harness.openssl_client(host, PORT, groups="secp521r1:secp384r1")
    assert classical.negotiated_group == "secp521r1"
    assert not harness.openssl_client(host, PORT, groups="secp384r1").ok
    assert "limit: classical fallback is ON (secp521r1)" in container.stderr()


def test_an_empty_fallback_list_refuses_classical_clients(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"nofb-{spec.id}"
    container = start_proxy(harness, image, host, {**BACKEND, "PQTK_FALLBACK_GROUPS": ""})
    assert harness.openssl_client(host, PORT).negotiated_group == HYBRID
    assert not harness.openssl_client(host, PORT, groups="secp384r1:X25519:secp256r1").ok
    assert "classical fallback is ON" not in container.stderr()
    assert "self-test PASS" in container.stderr()


# -- IMG-R6: the other variables ----------------------------------------------


def test_the_listen_port_and_the_default_service_name(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"port-{spec.id}"
    container = start_proxy(harness, image, host, {**BACKEND, "PQTK_LISTEN": "9443"})
    assert harness.openssl_client(host, 9443).negotiated_group == HYBRID
    assert harness.curl(f"https://{host}:9443/port-test").status == 404
    # With no PQTK_SERVICE, the `service` field is the container host name.
    hostname = container.exec("cat", "/proc/sys/kernel/hostname").stdout.strip()
    assert container.log_line_for("/port-test")["service"] == hostname


def test_selftest_off_says_that_there_is_no_proof(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"noselftest-{spec.id}"
    container = start_proxy(harness, image, host, {**BACKEND, "PQTK_SELFTEST": "off"})
    stderr = container.stderr()
    assert "self-test is OFF" in stderr
    assert "no proof of PQ key exchange" in stderr
    assert "self-test PASS" not in stderr
    # The limit lines do not depend on the self-test.
    assert "limit: classical fallback is ON (secp384r1)" in stderr


def test_sigterm_stops_the_container_cleanly(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    container = start_proxy(harness, image, f"stopme-{spec.id}", BACKEND)
    start = time.monotonic()
    docker("stop", "-t", "20", container.name)
    assert time.monotonic() - start < 10, "the entrypoint did not forward the signal"
    assert container.inspect("{{.State.ExitCode}}") == "0"


def test_a_weak_certificate_is_named_at_startup(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """IMG-R23: an RSA 2048 certificate is a limit line, not a failure."""
    harness.make_cert("rsa2048", "-newkey", "rsa:2048")
    env = {**BACKEND, "PQTK_CERT": "/certs/rsa2048.crt", "PQTK_KEY": "/certs/rsa2048.key"}
    container = start_proxy(harness, image, f"weak-{spec.id}", env)
    stderr = container.stderr()
    assert "self-test PASS" in stderr
    assert (
        "limit: the certificate is weak (key: RSA, 2048 bits; signature: "
        "sha256WithRSAEncryption). See docs/certificates.md."
    ) in stderr
    assert (REPO_ROOT / "docs" / "certificates.md").is_file()


# -- A bad setting stops the container before it listens ----------------------

BAD_SETTINGS = [
    ("nobackend", {}, "PQTK_BACKEND is not set"),
    (
        "fbhybrid",
        {**BACKEND, "PQTK_FALLBACK_GROUPS": "X25519MLKEM768"},
        "the fallback list takes classical groups only",
    ),
    ("fbbogus", {**BACKEND, "PQTK_FALLBACK_GROUPS": "bogus"}, "unknown group: bogus"),
    (
        "fbinject",
        {**BACKEND, "PQTK_FALLBACK_GROUPS": "secp384r1; ssl_protocols TLSv1"},
        "unknown group",
    ),
    (
        "inject",
        {"PQTK_BACKEND": "backend:80; } server { listen 9999"},
        "PQTK_BACKEND has a character that is not permitted",
    ),
    (
        "certinject",
        {**BACKEND, "PQTK_CERT": "/certs/tls.crt; x"},
        "PQTK_CERT has a character that is not permitted",
    ),
    (
        "keyinject",
        {**BACKEND, "PQTK_KEY": "/certs/tls.key\nx"},
        "PQTK_KEY has a character that is not permitted",
    ),
    (
        "cainject",
        {**BACKEND, "PQTK_BACKEND_TLS": "verify", "PQTK_BACKEND_CA": "/certs/tls.crt }"},
        "PQTK_BACKEND_CA has a character that is not permitted",
    ),
    ("noport", {"PQTK_BACKEND": "backend"}, "PQTK_BACKEND must be host:port"),
    ("path", {"PQTK_BACKEND": "backend/x:80"}, "PQTK_BACKEND must be host:port"),
    ("profile", {**BACKEND, "PQTK_PROFILE": "strict"}, "unknown profile: strict"),
    ("lowport", {**BACKEND, "PQTK_LISTEN": "443"}, "PQTK_LISTEN must be from"),
    ("nokey", {**BACKEND, "PQTK_KEY": "/certs/none.key"}, "cannot read the key"),
    ("selftest", {**BACKEND, "PQTK_SELFTEST": "no"}, "PQTK_SELFTEST must be one of: on off"),
    ("btls", {**BACKEND, "PQTK_BACKEND_TLS": "yes"}, "PQTK_BACKEND_TLS must be one of"),
    (
        "noca",
        {**BACKEND, "PQTK_BACKEND_TLS": "verify", "PQTK_BACKEND_CA": "/certs/none.pem"},
        "cannot read the trust roots file",
    ),
    ("mode", {**BACKEND, "PQTK_MODE": "udp"}, "PQTK_MODE must be one of: http tcp"),
    ("metrics", {**BACKEND, "PQTK_METRICS": "1"}, "PQTK_METRICS must be one of: on off"),
    (
        "clash",
        {**BACKEND, "PQTK_METRICS": "on", "PQTK_LISTEN": "9145"},
        "PQTK_LISTEN cannot be 9145 when PQTK_METRICS is on",
    ),
    ("service", {**BACKEND, "PQTK_SERVICE": 'a"b'}, "PQTK_SERVICE has a character"),
    ("noconfig", {"PQTK_CONFIG": "/etc/none.conf"}, "cannot read the config file"),
]


@pytest.mark.parametrize(("alias", "env", "reason"), BAD_SETTINGS, ids=[b[0] for b in BAD_SETTINGS])
def test_a_bad_setting_stops_the_container_before_it_listens(
    harness: Harness,
    spec: ImageSpec,
    image: str,
    backend: Container,
    alias: str,
    env: dict[str, str],
    reason: str,
) -> None:
    container = harness.start(image, f"{alias}-{spec.id}", env=env)
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert f"{spec.name}: ERROR" in stderr
    assert reason in stderr, stderr
    assert "self-test" not in stderr
    assert container.stdout() == ""


def test_tcp_mode_is_refused_where_the_proxy_has_none(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """IMG-R17: `pqtk-caddy` and `pqtk-envoy` refuse `PQTK_MODE=tcp` before they listen."""
    if "tcp" in spec.modes:
        pytest.skip("this image has a stream mode; see test_image_features.py")
    container = harness.start(image, f"tcp-{spec.id}", env={**BACKEND, "PQTK_MODE": "tcp"})
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert f"PQTK_MODE=tcp is not available in {spec.name}. It supports: http." in stderr
    assert "self-test" not in stderr


def test_a_fallback_group_that_the_proxy_does_not_support_is_refused(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """IMG-R25. Caddy and Envoy have no X448."""
    if spec.proxy not in ("caddy", "envoy"):
        pytest.skip("the OpenSSL images support every group in the table")
    env = {**BACKEND, "PQTK_FALLBACK_GROUPS": "X448"}
    container = harness.start(image, f"x448-{spec.id}", env=env)
    assert container.wait(timeout=60) == 1
    assert f"the server {spec.proxy} does not support the group X448" in container.stderr()


# -- IMG-R4: fail closed. Each test breaks the config on purpose. --------------


def stopped_by_the_self_test(container: Container) -> str:
    exit_code = container.wait(timeout=90)
    stderr = container.stderr()
    assert exit_code == 1, stderr
    assert "self-test FAILED" in stderr
    assert "self-test PASS" not in stderr
    assert not container.running()
    return stderr


def test_a_group_list_with_no_hybrid_group_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    """The self-test sees a classical handshake; the container exits non-zero."""
    container = harness.start(
        image,
        f"broken-{spec.id}",
        env=BACKEND,
        files={template_in_image(spec): with_groups(spec, tmp_path, P384[spec.proxy])},
    )
    stderr = stopped_by_the_self_test(container)
    assert "classical group secp384r1" in stderr


def test_a_group_list_with_no_tier_separator_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R18: an OpenSSL `:` list gives a modern client the hybrid group, but it gives a
    classical handshake to a client that sends a classical key share. The self-test sees it."""
    if spec.proxy not in ("nginx", "haproxy"):
        pytest.skip("only OpenSSL has the tuple separator")
    container = harness.start(
        image,
        f"onetier-{spec.id}",
        env=BACKEND,
        files={template_in_image(spec): with_groups(spec, tmp_path, "X25519MLKEM768:secp384r1")},
    )
    stderr = stopped_by_the_self_test(container)
    assert "does not prefer the hybrid groups" in stderr
    assert "secp384r1" in stderr


def test_a_config_with_no_cipher_setting_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R22: with the proxy's default ciphers the server takes AES-128. The self-test sees it."""
    if not spec.limits_tls13_ciphers:
        pytest.skip("this proxy has no TLS 1.3 cipher setting; its limit is stated")
    text = template_path(spec).read_text()
    lines = [line for line in text.splitlines(keepends=True) if "${PQTK_CIPHER" in line]
    assert len(lines) >= 2, lines
    for line in lines:
        text = text.replace(line, "")
    path = tmp_path / template_path(spec).name
    path.write_text(text)
    container = harness.start(
        image, f"nociphers-{spec.id}", env=BACKEND, files={template_in_image(spec): path}
    )
    stderr = stopped_by_the_self_test(container)
    assert "TLS_AES_128_GCM_SHA256" in stderr


def test_envoy_with_no_group_list_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    """Envoy offers no hybrid group without `ecdh_curves`. The image never serves in that state."""
    if spec.proxy != "envoy":
        pytest.skip("only Envoy has a classical default")
    old = "                  ecdh_curves: [${PQTK_GROUPS_COMMA}]\n"
    path = broken_template(spec, tmp_path, old, "")
    container = harness.start(
        image, f"nocurves-{spec.id}", env=BACKEND, files={template_in_image(spec): path}
    )
    stderr = stopped_by_the_self_test(container)
    assert "classical group X25519" in stderr


def test_a_group_list_that_the_proxy_rejects_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    container = harness.start(
        image,
        f"badgroup-{spec.id}",
        env=BACKEND,
        files={template_in_image(spec): with_groups(spec, tmp_path, "NoSuchGroup")},
    )
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert f"{spec.proxy} refused the config" in stderr
    assert "self-test" not in stderr


def test_a_template_with_an_unknown_tag_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    text = template_path(spec).read_text() + "@nosuchtag line\n"
    path = tmp_path / template_path(spec).name
    path.write_text(text)
    container = harness.start(
        image, f"badtag-{spec.id}", env=BACKEND, files={template_in_image(spec): path}
    )
    assert container.wait(timeout=60) == 1
    assert "has a tag or a variable that the image does not know" in container.stderr()
