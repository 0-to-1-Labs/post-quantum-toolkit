"""The other functions of the proxy images.

- The backend hop (`PQTK_BACKEND_TLS`), spec 01 design "Backend hop".
- A native config file from the user (`PQTK_CONFIG`), IMG-R26.
- Reload with no dropped connection (`SIGHUP`), IMG-R13.
- Stream mode (`PQTK_MODE=tcp`), IMG-R17.
- Metrics (`PQTK_METRICS`), spec 01 design "Metrics".
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import NGINX, ImageSpec
from pqtk_harness.profiles import canonical_group
from pqtk_harness.versions import pinned

PORT = 8443
HYBRID = "X25519MLKEM768"
# `compat` is an explicit choice: these tests cover the fallback and TLS 1.2 also.
BACKEND = {"PQTK_BACKEND": "backend:80", "PQTK_PROFILE": "compat"}
CONF_NAME = {
    "nginx": "nginx.conf",
    "haproxy": "haproxy.cfg",
    "caddy": "Caddyfile",
    "envoy": "envoy.yaml",
}
# The rendered `compat` group list of each image, and a classical-only list in the same spelling.
RENDERED_GROUPS = {
    "nginx": ("X25519MLKEM768:SecP256r1MLKEM768/secp384r1", "secp384r1"),
    "haproxy": ("X25519MLKEM768:SecP256r1MLKEM768/secp384r1", "secp384r1"),
    "caddy": ("curves x25519mlkem768 secp384r1", "curves secp384r1"),
    "envoy": ("[X25519MLKEM768, P-384]", "[P-384]"),
}


# -- The backend hop ----------------------------------------------------------


@pytest.fixture(scope="module")
def tls_backend(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> Iterator[Container]:
    """A TLS backend that logs the negotiated group: `pqtk-nginx` with a certificate
    that a test CA signed for the name `tlsbackend`."""
    harness.make_chain("tlsb", "tlsbackend")
    env = {
        **BACKEND,
        "PQTK_CERT": "/certs/tlsb.crt",
        "PQTK_KEY": "/certs/tlsb.key",
        "PQTK_SERVICE": "tlsbackend",
    }
    yield harness.start_proxy(build_image(NGINX), "tlsbackend", env)


def hop_env(mode: str, **more: str) -> dict[str, str]:
    return {"PQTK_BACKEND": "tlsbackend:8443", "PQTK_BACKEND_TLS": mode, **more}


@pytest.mark.parametrize("mode", ["on", "verify"])
def test_the_backend_hop_negotiates_the_hybrid_group(
    harness: Harness, spec: ImageSpec, image: str, tls_backend: Container, mode: str
) -> None:
    """The proof is the backend's own access log."""
    host = f"hop-{mode}-{spec.id}"
    more = {"PQTK_BACKEND_CA": "/certs/tlsb-ca.crt"} if mode == "verify" else {}
    harness.start_proxy(image, host, hop_env(mode, **more))
    path = f"/hop-{mode}-{spec.id}"
    response = harness.curl(f"https://{host}:{PORT}{path}")
    assert response.status == 404, response  # the answer of the last backend in the chain
    entry = tls_backend.log_line_for(path)
    assert entry["tls_group"] == HYBRID
    assert entry["tls_version"] == "TLSv1.3"


def test_verify_refuses_a_backend_certificate_that_it_does_not_trust(
    harness: Harness, spec: ImageSpec, image: str, tls_backend: Container
) -> None:
    """With the default trust roots, the test CA is unknown."""
    host = f"hop-untrusted-{spec.id}"
    container = harness.start_proxy(image, host, hop_env("verify"))
    path = f"/hop-untrusted-{spec.id}"
    response = harness.curl(f"https://{host}:{PORT}{path}")
    assert response.status in (502, 503), response
    time.sleep(1)
    assert all(entry.get("path") != path for entry in tls_backend.access_log())
    # The self-test does not test the hop. The proxy itself still passed.
    assert "self-test PASS" in container.stderr()


def test_verify_refuses_a_backend_certificate_for_another_name(
    harness: Harness,
    spec: ImageSpec,
    image: str,
    tls_backend: Container,
    build_image: Callable[[ImageSpec], str],
) -> None:
    """The certificate is for `tlsbackend`. This backend has the name `othername`."""
    other_env = {**BACKEND, "PQTK_CERT": "/certs/tlsb.crt", "PQTK_KEY": "/certs/tlsb.key"}
    other = harness.start_proxy(build_image(NGINX), f"othername-{spec.id}", other_env)
    host = f"hop-name-{spec.id}"
    env = {
        "PQTK_BACKEND": f"othername-{spec.id}:8443",
        "PQTK_BACKEND_TLS": "verify",
        "PQTK_BACKEND_CA": "/certs/tlsb-ca.crt",
    }
    harness.start_proxy(image, host, env)
    response = harness.curl(f"https://{host}:{PORT}/hop-name")
    assert response.status in (502, 503), response
    time.sleep(1)
    assert all(entry.get("path") != "/hop-name" for entry in other.access_log())


def test_the_backend_hop_has_no_classical_fallback(
    harness: Harness, spec: ImageSpec, image: str
) -> None:
    """A backend with classical groups only: the hop fails, also under `compat`."""
    backend_host = f"classicalb-{spec.id}"
    harness.openssl_server(backend_host, "secp384r1:X25519:secp256r1", 8443)
    host = f"hop-classical-{spec.id}"
    env = {"PQTK_BACKEND": f"{backend_host}:8443", "PQTK_BACKEND_TLS": "on"}
    harness.start_proxy(image, host, env)
    response = harness.curl(f"https://{host}:{PORT}/")
    assert response.status in (502, 503), response


# -- A Unix socket backend (IMG-R28) ------------------------------------------

UNIX_CONF = Path(__file__).with_name("unix-backend-nginx.conf")


@pytest.fixture(scope="module")
def unix_volume(harness: Harness) -> str:
    """A volume with the socket of a backend that listens on a Unix socket only."""
    volume = harness.make_volume("sock")
    harness.start(
        pinned("NGINX_IMAGE"),
        "unixbackend",
        certs=False,
        files={"/etc/nginx/nginx.conf": UNIX_CONF},
        docker_args=["-v", f"{volume}:/sock"],
    )
    return volume


# -- A classical TLS backend on the loopback address (IMG-R45) ------------------

# The groups of an old server (OpenSSL 3.0): classical only. With `local`, each proxy
# offers the default list of its TLS library; Envoy has no P-384 in that list (tested
# 2026-12-06), so a backend with P-384 only would not fit Envoy.
CLASSICAL_GROUPS = "X25519:prime256v1:secp384r1"


def test_local_permits_a_classical_tls_backend_on_the_loopback_address(
    harness: Harness, spec: ImageSpec, image: str
) -> None:
    """The backend has classical groups only. The proxy shares its network namespace, so
    the backend is at 127.0.0.1, as for a sidecar in a pod or a front end on a host."""
    name = f"local-{spec.id}"
    harness.make_cert(name)
    old = harness.start(
        harness.toolbox_image, name, entrypoint="",
        command=["sh", "-c", f"openssl s_server -accept 4433 -cert /certs/{name}.crt"
                             f" -key /certs/{name}.key -groups {CLASSICAL_GROUPS} -www -quiet"],
    )  # fmt: skip
    harness.wait_tls(name, 4433)
    env = {"PQTK_BACKEND": "127.0.0.1:4433", "PQTK_BACKEND_TLS": "local", "PQTK_SERVICE": name}
    proxy = harness.start(image, f"{name}-proxy", env=env, network=f"container:{old.name}")
    proxy.wait_for_stderr("self-test PASS", timeout=90)
    assert "limit: the backend hop is classical TLS with no certificate check" in proxy.stderr()
    # The listener of the proxy has the profile as before; the request reaches the backend.
    assert harness.openssl_client(name, PORT).negotiated_group == HYBRID
    answer = harness.curl(f"https://{name}:{PORT}/")
    assert answer.status == 200, answer
    assert "s_server" in answer.body
    docker("rm", "-f", proxy.name, old.name)


def test_on_still_refuses_that_backend(harness: Harness, spec: ImageSpec, image: str) -> None:
    """The same backend with `on`: the hop needs a hybrid group, and the backend has none."""
    name = f"strict-{spec.id}"
    harness.make_cert(name)
    old = harness.start(
        harness.toolbox_image, name, entrypoint="",
        command=["sh", "-c", f"openssl s_server -accept 4433 -cert /certs/{name}.crt"
                             f" -key /certs/{name}.key -groups {CLASSICAL_GROUPS} -www -quiet"],
    )  # fmt: skip
    harness.wait_tls(name, 4433)
    env = {"PQTK_BACKEND": "127.0.0.1:4433", "PQTK_BACKEND_TLS": "on", "PQTK_SERVICE": name}
    proxy = harness.start(image, f"{name}-proxy", env=env, network=f"container:{old.name}")
    proxy.wait_for_stderr("self-test PASS", timeout=90)
    assert harness.curl(f"https://{name}:{PORT}/").status in (502, 503)
    docker("rm", "-f", proxy.name, old.name)


def test_local_with_a_backend_on_another_host_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str
) -> None:
    env = {"PQTK_BACKEND": "backend:443", "PQTK_BACKEND_TLS": "local"}
    container = harness.start(image, f"localbad-{spec.id}", env=env)
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert "PQTK_BACKEND_TLS=local is for a backend at 127.0.0.1, ::1, or localhost only" in stderr
    assert "self-test" not in stderr
    docker("rm", "-f", container.name)


def test_a_unix_socket_backend(
    harness: Harness, spec: ImageSpec, image: str, unix_volume: str
) -> None:
    host = f"unix-{spec.id}"
    env = {"PQTK_BACKEND": "unix:/sock/app.sock"}
    container = harness.start_proxy(image, host, env, docker_args=["-v", f"{unix_volume}:/sock"])
    assert "self-test PASS" in container.stderr()
    response = harness.curl(f"https://{host}:{PORT}/unix-{spec.id}")
    assert response.status == 200
    assert response.body.strip() == f"unix-backend /unix-{spec.id}"
    assert container.log_line_for(f"/unix-{spec.id}")["status"] == 200


def test_a_unix_socket_backend_in_stream_mode(
    harness: Harness, spec: ImageSpec, image: str, unix_volume: str
) -> None:
    if "tcp" not in spec.modes:
        pytest.skip("this image refuses PQTK_MODE=tcp")
    host = f"unixtcp-{spec.id}"
    env = {"PQTK_BACKEND": "unix:/sock/app.sock", "PQTK_MODE": "tcp"}
    harness.start_proxy(image, host, env, docker_args=["-v", f"{unix_volume}:/sock"])
    response = harness.curl(f"https://{host}:{PORT}/stream")
    assert response.status == 200
    assert response.body.strip() == "unix-backend /stream"


@pytest.mark.parametrize(
    ("env", "reason"),
    [
        (
            {"PQTK_BACKEND": "unix:/sock/app.sock", "PQTK_BACKEND_TLS": "on"},
            "A Unix socket backend takes PQTK_BACKEND_TLS=off only",
        ),
        ({"PQTK_BACKEND": "unix:app.sock"}, "must be an absolute path"),
        ({"PQTK_BACKEND": "unix:/sock/a b"}, "PQTK_BACKEND has a character that is not permitted"),
    ],
    ids=["tls", "relative", "inject"],
)
def test_a_bad_unix_socket_setting_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, env: dict[str, str], reason: str
) -> None:
    container = harness.start(image, f"unixbad-{spec.id}", env=env)
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert reason in stderr, stderr
    assert "self-test" not in stderr
    docker("rm", "-f", container.name)


# -- A native config file from the user (IMG-R26) -----------------------------


def rendered_config(harness: Harness, spec: ImageSpec, image: str, tmp_path: Path) -> str:
    """A full native config: the one that the image renders under `compat`."""
    container = harness.start_proxy(image, f"render-{spec.id}", BACKEND)
    local = tmp_path / "rendered"
    docker("cp", f"{container.name}:/tmp/pqtk/{CONF_NAME[spec.proxy]}", str(local))
    docker("rm", "-f", container.name)
    return local.read_text()


def native_path(spec: ImageSpec) -> str:
    return f"/etc/pqtk/native-{CONF_NAME[spec.proxy]}"


def test_a_native_config_from_the_user_gets_the_self_test(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    config = tmp_path / "native"
    config.write_text(rendered_config(harness, spec, image, tmp_path))
    host = f"native-{spec.id}"
    # The config is the `compat` render, so the self-test must check that profile.
    env = {"PQTK_CONFIG": native_path(spec), "PQTK_PROFILE": "compat"}
    container = harness.start_proxy(image, host, env, files={native_path(spec): config})
    stderr = container.stderr()
    assert f"PQTK_CONFIG is set: {spec.name} uses your config file {native_path(spec)}" in stderr
    assert "self-test PASS" in stderr
    assert harness.openssl_client(host, PORT).negotiated_group == HYBRID
    assert harness.curl(f"https://{host}:{PORT}/").status == 200


def test_a_native_config_with_classical_groups_only_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    text = rendered_config(harness, spec, image, tmp_path)
    good, classical = RENDERED_GROUPS[spec.proxy]
    assert text.count(good) == 1, text
    config = tmp_path / "native"
    config.write_text(text.replace(good, classical))
    container = harness.start(
        image,
        f"native-bad-{spec.id}",
        env={"PQTK_CONFIG": native_path(spec)},
        files={native_path(spec): config},
    )
    assert container.wait(timeout=90) == 1
    stderr = container.stderr()
    assert "self-test FAILED" in stderr
    assert "classical group secp384r1" in stderr
    assert "self-test PASS" not in stderr


# -- The certificate signature in the log line, and the log file ---------------


def test_the_log_line_names_the_certificate_signature_algorithm(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """The harness certificate is ECDSA P-384 with SHA-384."""
    host = f"certsig-{spec.id}"
    container = harness.start_proxy(image, host, BACKEND)
    assert harness.curl(f"https://{host}:{PORT}/certsig").status == 404
    assert container.log_line_for("/certsig")["tls_cert_sig"] == "ecdsa-with-SHA384"


def test_an_ml_dsa_certificate_gives_a_pq_signature_name(
    harness: Harness, nginx_image: str, backend: Container
) -> None:
    """Only OpenSSL 3.5 serves an ML-DSA certificate here; the client must know ML-DSA."""
    harness.make_cert("mldsa65", "-newkey", "ML-DSA-65")
    env = {**BACKEND, "PQTK_CERT": "/certs/mldsa65.crt", "PQTK_KEY": "/certs/mldsa65.key"}
    container = harness.start_proxy(nginx_image, "certsig-mldsa", env)
    assert harness.curl(f"https://certsig-mldsa:{PORT}/mldsa").status == 404
    assert container.log_line_for("/mldsa")["tls_cert_sig"] == "ML-DSA-65"


def test_the_access_log_file_gets_the_same_lines(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    volume = harness.make_volume(f"logs-{spec.id}")
    # A new volume belongs to root. The image user must write to it.
    docker(
        "run", "--rm", "-v", f"{volume}:/logs", harness.toolbox_image,
        "chown", "101:101", "/logs",
    )  # fmt: skip
    env = {**BACKEND, "PQTK_ACCESS_LOG_FILE": "/logs/access.log"}
    host = f"logfile-{spec.id}"
    if spec.proxy in ("haproxy", "caddy"):
        # These two proxies cannot write a second copy of the access log.
        container = harness.start(image, host, env=env, docker_args=["-v", f"{volume}:/logs"])
        assert container.wait(timeout=60) == 1
        assert f"PQTK_ACCESS_LOG_FILE is not available in {spec.name}" in container.stderr()
        return
    container = harness.start_proxy(image, host, env, docker_args=["-v", f"{volume}:/logs"])
    assert harness.curl(f"https://{host}:{PORT}/to-file").status == 404
    entry = container.log_line_for("/to-file")
    for _ in range(60):
        text = container.exec("cat", "/logs/access.log", check=False).stdout
        if "/to-file" in text:
            break
        time.sleep(0.25)
    lines = [json.loads(line) for line in text.splitlines() if "/to-file" in line]
    assert lines == [entry]


# -- Reload (IMG-R13) ---------------------------------------------------------

REQUESTS = 500


def test_a_reload_drops_no_connection_and_reads_the_new_certificate(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    if not spec.reload:
        pytest.skip("this image has no reload; see the next test")
    name = f"rot-{spec.proxy}"
    harness.make_cert(name, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-sha384")
    host = f"reload-{spec.id}"
    env = {**BACKEND, "PQTK_CERT": f"/certs/{name}.crt", "PQTK_KEY": f"/certs/{name}.key"}
    container = harness.start_proxy(image, host, env)
    before = harness.served_cert_fingerprint(host, PORT)

    # A new certificate and key in the same files.
    harness.make_cert(name, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-sha384")
    client = harness.request_loop(f"loop-{spec.id}", f"https://{host}:{PORT}/", REQUESTS)
    for _ in range(3):
        time.sleep(1)
        docker("kill", "-s", "HUP", container.name)
    assert client.wait(timeout=300) == 0
    statuses = client.stdout().split()
    assert len(statuses) == REQUESTS
    assert statuses.count("200") == REQUESTS, sorted(set(statuses))

    container.wait_for_stderr("self-test PASS after the reload")
    assert container.running()
    # IMG-R24 holds after a reload also: `access_log` fails on a line that is not JSON.
    assert len(container.access_log()) >= REQUESTS
    assert harness.served_cert_fingerprint(host, PORT) != before
    assert container.access_log()[-1]["tls_cert_sig"] == "ecdsa-with-SHA384"

    # A certificate with another signature algorithm: the log field follows it.
    harness.make_cert(name, "-newkey", "rsa:3072", "-sha256")
    docker("kill", "-s", "HUP", container.name)
    time.sleep(4)
    assert harness.curl(f"https://{host}:{PORT}/after-rsa").status == 404
    assert container.log_line_for("/after-rsa")["tls_cert_sig"] == "sha256WithRSAEncryption"
    run = harness.probe("check", f"{host}:{PORT}", "--profile", "compat", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr

    # A reload with a broken key file is refused. The old state stays.
    time.sleep(4)  # let the reloads from the loop above end
    current = harness.served_cert_fingerprint(host, PORT)
    harness.write_cert_file(f"{name}.key", "not a key\n")
    docker("kill", "-s", "HUP", container.name)
    container.wait_for_stderr("reload REFUSED")
    assert container.running()
    assert harness.served_cert_fingerprint(host, PORT) == current


def test_sighup_changes_nothing_on_an_image_with_no_reload(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    if spec.reload:
        pytest.skip("this image has a reload; see the test above")
    host = f"noreload-{spec.id}"
    container = harness.start_proxy(image, host, BACKEND)
    docker("kill", "-s", "HUP", container.name)
    container.wait_for_stderr(f"SIGHUP: {spec.name} has no reload. Restart the container.")
    assert container.running()
    assert harness.openssl_client(host, PORT).negotiated_group == HYBRID


# -- Stream mode (IMG-R17) ----------------------------------------------------

BANNER_CONF = Path(__file__).with_name("stream-banner-nginx.conf")
BANNER = "pqtk-tcp-banner"


def test_stream_mode_passes_bytes_and_logs_the_group(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    if "tcp" not in spec.modes:
        pytest.skip("this image refuses PQTK_MODE=tcp; see test_image_settings.py")
    # A backend that is not HTTP: it sends one line and closes.
    harness.start(
        pinned("NGINX_IMAGE"),
        f"banner-{spec.id}",
        certs=False,
        files={"/etc/nginx/nginx.conf": BANNER_CONF},
    )
    host = f"tcp-{spec.id}"
    env = {"PQTK_BACKEND": f"banner-{spec.id}:7000", "PQTK_MODE": "tcp", "PQTK_SERVICE": host}
    container = harness.start_proxy(image, host, env)
    assert "self-test PASS" in container.stderr()

    run = harness.probe("check", f"{host}:{PORT}", "--profile", "compat", "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    assert harness.openssl_client(host, PORT).negotiated_group == HYBRID
    assert BANNER in harness.tls_read(host, PORT)

    lines = container.access_log()
    assert lines
    served = [line for line in lines if line["tls_group"]]
    assert served, lines
    for line in served:
        assert set(line) == {
            "time",
            "service",
            "client_addr",
            "tls_version",
            "tls_group",
            "tls_cipher",
            "tls_cert_sig",
        }
        assert line["service"] == host
    assert any(canonical_group(line["tls_group"]) == HYBRID for line in served)


def test_stream_mode_carries_a_request_and_its_response(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """Both directions: the proxy knows no HTTP here, and the HTTP backend still answers."""
    if "tcp" not in spec.modes:
        pytest.skip("this image refuses PQTK_MODE=tcp")
    host = f"tcphttp-{spec.id}"
    harness.start_proxy(image, host, {**BACKEND, "PQTK_MODE": "tcp"})
    response = harness.curl(f"https://{host}:{PORT}/")
    assert response.status == 200
    assert "Welcome to nginx" in response.body


def test_stream_mode_with_the_backend_hop(
    harness: Harness, spec: ImageSpec, image: str, tls_backend: Container
) -> None:
    """`PQTK_MODE=tcp` with `PQTK_BACKEND_TLS`: TLS to the client and TLS to the backend."""
    if "tcp" not in spec.modes:
        pytest.skip("this image refuses PQTK_MODE=tcp")
    host = f"tcphop-{spec.id}"
    env = {
        "PQTK_BACKEND": "tlsbackend:8443",
        "PQTK_BACKEND_TLS": "verify",
        "PQTK_BACKEND_CA": "/certs/tlsb-ca.crt",
        "PQTK_MODE": "tcp",
    }
    harness.start_proxy(image, host, env)
    path = f"/tcphop-{spec.id}"
    assert harness.curl(f"https://{host}:{PORT}{path}").status == 404
    entry = tls_backend.log_line_for(path)
    assert entry["tls_group"] == HYBRID
    assert entry["tls_version"] == "TLSv1.3"


# -- Metrics ------------------------------------------------------------------


def test_metrics_are_off_by_default(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"nometrics-{spec.id}"
    harness.start_proxy(image, host, BACKEND)
    response = harness.curl(f"http://{host}:9145/metrics")
    assert response.exit_code != 0
    assert response.status == 0


def test_metrics_on_port_9145(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"metrics-{spec.id}"
    container = harness.start_proxy(image, host, {**BACKEND, "PQTK_METRICS": "on"})
    assert "self-test PASS" in container.stderr()
    # Make traffic first: some exporters print a metric only after its first event.
    assert harness.curl(f"https://{host}:{PORT}/").status == 200
    response = harness.curl(f"http://{host}:9145/metrics")
    assert response.status == 200
    assert "# TYPE " in response.body
    for path in ("/", "/stats", "/quitquitquit", "/metrics/x"):
        assert harness.curl(f"http://{host}:9145{path}").status == 404, path
    # The metrics request is not an access log line of the TLS listener.
    assert all(entry.get("path") != "/metrics" for entry in container.access_log())
