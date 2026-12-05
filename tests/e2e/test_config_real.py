"""The real test of the config generator (plan M4.5).

For each server and profile: put the generated config into the official image
of the server, run the server's own config check, start the server, and run
`pqtk-probe check`. Covers GEN-R6, GEN-R7, GEN-R13, GEN-R15, GEN-R17, and GEN-R18.
The servers are the official images, not the project images.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from pqtk_config import Fragment, Refusal, data, generate
from pqtk_harness import Container, Harness, names
from pqtk_harness.harness import docker
from pqtk_harness.images import ImageSpec
from pqtk_harness.versions import pinned

PORT = 8443
HYBRID = "X25519MLKEM768"
PROFILES = ("compat", "pq-required", "cnsa")


@dataclass(frozen=True)
class Target:
    """One official image and the versions that it holds."""

    id: str
    server: str
    pin: str
    version: str
    lib: str
    lib_version: str


TARGETS = [
    Target("nginx", "nginx", "NGINX_IMAGE", "1.31.10", "openssl", "3.5.9"),
    Target("nginx-stable", "nginx", "NGINX_STABLE_IMAGE", "1.30.8", "openssl", "3.5.9"),
    Target("haproxy", "haproxy", "HAPROXY_IMAGE", "3.3.19", "openssl", "3.5.9"),
    Target("haproxy-lts", "haproxy", "HAPROXY_LTS_IMAGE", "3.4.9", "openssl", "3.5.9"),
    Target("apache", "apache", "HTTPD_IMAGE", "2.4.71", "openssl", "3.5.9"),
    Target("caddy", "caddy", "CADDY_IMAGE", "2.11.9", "go", "1.27.3"),
    Target("traefik", "traefik", "TRAEFIK_IMAGE", "3.8.0", "go", "1.27.4"),
    Target("envoy", "envoy", "ENVOY_IMAGE", "1.39.6", "boringssl", "1.39.6"),
]
CELLS = [(target, profile) for target in TARGETS for profile in PROFILES]

NGINX_SERVER = """server {
    listen 8443 ssl;
    ssl_certificate /certs/tls.crt;
    ssl_certificate_key /certs/tls.key;
    access_log /dev/stdout pqtk_json;
    location / { return 200 "ok\\n"; }
}
"""
HAPROXY_REST = """
crt-store test
    load crt "/certs/tls.crt" key "/certs/tls.key" alias "main"
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend tls
    bind :8443 ssl crt "@test/main"
    http-request return status 200 content-type text/plain string "ok"
"""
APACHE_BEFORE = """LoadModule ssl_module modules/mod_ssl.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
Listen 8443
"""
APACHE_VHOST = """<VirtualHost *:8443>
    SSLEngine on
    SSLCertificateFile /certs/tls.crt
    SSLCertificateKeyFile /certs/tls.key
</VirtualHost>
"""


def indent(text: str, prefix: str) -> str:
    return "".join(prefix + line for line in text.splitlines(keepends=True))


def start(harness: Harness, target: Target, fragment: Fragment, tmp: Path, host: str) -> Container:
    """Build a server config around the generated text, check it, and start the server."""
    image = pinned(target.pin)
    text = fragment.text

    def write(name: str, content: str) -> Path:
        path = tmp / name
        path.write_text(content)
        return path

    if target.server == "nginx":
        files = {
            "/etc/nginx/conf.d/00-tls.conf": write("00-tls.conf", text),
            "/etc/nginx/conf.d/default.conf": write("default.conf", NGINX_SERVER),
        }
        container = harness.start(image, host, files=files)
        check = ["nginx", "-t"]
    elif target.server == "haproxy":
        config = write("haproxy.cfg", "global\n" + text + HAPROXY_REST)
        container = harness.start(
            image,
            host,
            files={"/usr/local/etc/haproxy/haproxy.cfg": config},
            docker_args=["--user", "101:101"],
        )
        check = ["haproxy", "-c", "-f", "/usr/local/etc/haproxy/haproxy.cfg"]
    elif target.server == "apache":
        config = write("pqtk.conf", APACHE_BEFORE + text + APACHE_VHOST)
        container = harness.start(
            image,
            host,
            files={"/usr/local/apache2/conf/pqtk.conf": config},
            command=[
                "sh",
                "-c",
                "echo 'Include conf/pqtk.conf' >> conf/httpd.conf && exec httpd-foreground",
            ],
        )
        check = ["httpd", "-t"]
    elif target.server == "caddy":
        caddyfile = (
            "{\n\tadmin off\n\tauto_https off\n}\n:8443 {\n\ttls /certs/tls.crt /certs/tls.key {\n"
            + indent(text, "\t\t")
            + '\t}\n\trespond "ok"\n}\n'
        )
        container = harness.start(
            image, host, files={"/etc/caddy/Caddyfile": write("Caddyfile", caddyfile)}
        )
        check = ["caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
    elif target.server == "envoy":
        # GEN-R15: the server starts from the full output alone.
        assert list(fragment.files) == ["envoy.yaml"]
        container = harness.start(
            image, host, files={"/etc/envoy/envoy.yaml": write("envoy.yaml", text)}
        )
        check = [
            "envoy",
            "--mode",
            "validate",
            "-c",
            "/etc/envoy/envoy.yaml",
            "--log-level",
            "error",
        ]
    else:  # traefik
        assert sorted(fragment.files) == ["dynamic.yaml", "traefik.yaml"]
        volume = harness.make_volume(f"traefik-{host}")
        for name, content in fragment.files.items():
            docker(
                "run", "--rm", "-i", "-v", f"{volume}:/d", harness.toolbox_image,
                "sh", "-c", f"cat > /d/{name}",
                stdin=content,
            )  # fmt: skip
        container = harness.start(image, host, docker_args=["-v", f"{volume}:/etc/traefik:ro"])
        check = []
    harness.wait_tls(host, PORT)
    if check:
        result = container.exec(*check, check=False)
        assert result.returncode == 0, f"{' '.join(check)} failed:\n{result.stdout}"
    return container


def cell_id(cell: tuple[Target, str]) -> str:
    return f"{cell[0].id}:{cell[1]}"


@pytest.fixture(scope="module")
def backend(harness: Harness) -> Iterator[Container]:
    yield harness.start(pinned("NGINX_IMAGE"), "backend", certs=False)


@pytest.mark.parametrize("cell", CELLS, ids=cell_id)
def test_the_generated_config_passes_the_server_check_and_the_probe(
    harness: Harness, backend: Container, tmp_path: Path, cell: tuple[Target, str]
) -> None:
    target, profile = cell
    full = target.server in ("envoy", "traefik")
    try:
        fragment = generate(
            target.server, target.version, target.lib, target.lib_version, profile,
            fmt="full" if full else "fragment", backend="backend:80",
        )  # fmt: skip
    except Refusal as refusal:
        # Only `cnsa` on a server that cannot limit the TLS 1.3 cipher suites.
        assert profile == "cnsa" and target.server in ("caddy", "traefik", "envoy"), str(refusal)
        return
    assert fragment.verified is True
    host = f"gen-{target.id}-{profile}"
    start(harness, target, fragment, tmp_path, host)

    # The verify command of the output, with the real address.
    command = fragment.verify_command.replace("<host:port>", f"{host}:{PORT}").split()
    assert command[0] == names.PROBE_BIN
    run = harness.probe(*command[1:], "--json")
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.json["pass"] is True
    limits = data.load().server(target.server).tls13_ciphers
    assert run.json["accepts_aes128"] is (not limits)

    # The second client, and GEN-R13: a classical key share still gets the first tier.
    first = "MLKEM1024" if profile == "cnsa" else HYBRID
    client_groups = f"secp384r1:{first}"
    assert harness.openssl_client(host, PORT, groups=client_groups).negotiated_group == first
    classical = harness.openssl_client(host, PORT, groups="secp384r1:X25519:secp256r1")
    if profile == "compat":
        assert classical.negotiated_group == "secp384r1"
    else:
        assert not classical.ok
    # GEN-R17: the cipher list.
    aes128 = harness.openssl_client(
        host, PORT, groups=first, args=["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]
    )
    assert aes128.ok is (not limits)
    assert not harness.openssl_client(
        host, PORT, args=["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"]
    ).ok


def test_the_nginx_log_format_of_the_fragment_records_the_group(
    harness: Harness, tmp_path: Path
) -> None:
    """GEN-R9."""
    target = TARGETS[0]
    fragment = generate(target.server, target.version, target.lib, target.lib_version, "compat")
    container = start(harness, target, fragment, tmp_path, "gen-log")
    assert harness.curl(f"https://gen-log:{PORT}/logged").status == 200
    for _ in range(20):
        if "/logged" in container.stdout():
            break
        subprocess.run(["sleep", "0.25"], check=True)
    line = next(line for line in container.stdout().splitlines() if "/logged" in line)
    entry = json.loads(line)
    assert entry["tls_group"] == HYBRID
    assert entry["tls_version"] == "TLSv1.3"
    assert entry["path"] == "/logged"


@pytest.mark.parametrize("server", ["nginx", "haproxy", "caddy", "envoy"])
def test_the_lists_equal_the_output_of_the_probe(harness: Harness, server: str) -> None:
    """GEN-R18: the generator and `pqtk-probe profile --server` print the same lists."""
    target = next(t for t in TARGETS if t.server == server)
    for profile in PROFILES:
        probe = {
            syntax: harness.probe("profile", profile, "--server", server, "--syntax", syntax)
            for syntax in ("groups", "ciphers-tls13", "ciphers-tls12")
        }
        try:
            fragment = generate(
                target.server, target.version, target.lib, target.lib_version, profile
            )
        except Refusal:
            assert all(run.exit_code == 64 for run in probe.values())
            continue
        assert probe["groups"].stdout.strip() == fragment.groups
        assert probe["ciphers-tls12"].stdout.strip() == fragment.ciphers_tls12
        if data.load().server(server).tls13_ciphers:
            assert probe["ciphers-tls13"].stdout.strip() == fragment.ciphers_tls13


def test_the_images_and_the_generator_give_the_same_group_list(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> None:
    """Plan M4.9, on a real image: the rendered config of `pqtk-nginx` holds the
    group line of the fragment, character for character."""
    from pqtk_harness.images import NGINX

    container = harness.start_proxy(
        build_image(NGINX), "same-nginx", {"PQTK_BACKEND": "backend:80"}
    )
    rendered = container.exec("cat", "/tmp/pqtk/nginx.conf").stdout  # noqa: S108
    target = TARGETS[0]
    # Both sides use their default profile: `pq-required` (IMG-R36, GEN-R19).
    fragment = generate(
        target.server, target.version, target.lib, target.lib_version, "pq-required"
    )
    assert "secp384r1" not in fragment.text
    for line in fragment.text.splitlines():
        if line.startswith(("ssl_ecdh_curve", "ssl_conf_command", "ssl_ciphers", "ssl_protocols")):
            assert line in rendered, line
