"""The FIPS variants of pqtk-nginx and pqtk-haproxy (IMG-R20, IMG-R32 to IMG-R35).

The profile matrix runs on the FIPS variants also (test_image_matrix.py). This
file holds what differs: the module, the refusal of a group that the module
does not allow, the fail-closed start, and the claim text.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import ALL_FIPS_IMAGES, FIPS_IMAGES, FIPS_MODULE, HAPROXY, NGINX, ImageSpec
from pqtk_harness.versions import REPO_ROOT

PORT = 8443
# `compat` is an explicit choice: these tests cover the fallback and TLS 1.2 also.
BACKEND = {"PQTK_BACKEND": "backend:80", "PQTK_PROFILE": "compat"}
STANDARD = {"nginx": NGINX, "haproxy": HAPROXY}
HYBRIDS = ("X25519MLKEM768", "SecP256r1MLKEM768")
CLAIM = (
    "limit: this image is not FIPS 140-3 validated. It holds the OpenSSL FIPS Provider 3.5.9, "
    "built from the source of CMVP certificate 5586, and the provider runs in FIPS mode. "
    "The certificate does not list this environment (Debian 13, a container)."
)


@pytest.fixture(params=FIPS_IMAGES, ids=lambda spec: spec.id)
def spec(request: pytest.FixtureRequest) -> ImageSpec:
    return request.param  # type: ignore[no-any-return]


def modules_dir(image: str) -> str:
    """The OpenSSL modules directory of an image. Its path holds the architecture."""
    out = docker("run", "--rm", "--entrypoint", "openssl", image, "version", "-m").stdout
    return out.split('"')[1]


@pytest.mark.parametrize("spec", ALL_FIPS_IMAGES, ids=lambda spec: spec.id)
def test_the_startup_output_names_the_module_and_the_claim(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """IMG-R20 and IMG-R35, on each release line."""
    container = harness.start_proxy(image, f"fipsline-{spec.id}", BACKEND)
    stderr = container.stderr()
    assert f", {FIPS_MODULE} in FIPS mode, profile compat, group X25519MLKEM768" in stderr
    assert f"{spec.name}: {CLAIM}" in stderr
    for word in ("FIPS compliant", "FIPS certified", "is FIPS 140-3 validated"):
        assert word not in stderr


def test_the_module_is_the_only_new_file_in_the_modules_directory(
    spec: ImageSpec, image: str, build_image: Callable[[ImageSpec], str]
) -> None:
    """IMG-R32: the variant adds the module; the standard image has none."""
    standard = build_image(STANDARD[spec.proxy])

    def listing(name: str) -> set[str]:
        out = docker("run", "--rm", "--entrypoint", "ls", name, modules_dir(name)).stdout
        return set(out.split())

    assert listing(image) - listing(standard) == {"fips.so"}


def test_each_hybrid_group_of_the_profile_works_in_fips_mode(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"fipshybrid-{spec.id}"
    harness.start_proxy(image, host, BACKEND)
    for group in HYBRIDS:
        assert harness.openssl_client(host, PORT, groups=group).negotiated_group == group
    assert harness.probe("tls", f"{host}:{PORT}", "--json").json["negotiated_group"] == HYBRIDS[0]


def test_a_fallback_list_with_x25519_stops_the_fips_variant_only(
    harness: Harness,
    spec: ImageSpec,
    image: str,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
) -> None:
    """IMG-R34. The control: the standard image serves X25519 with the same setting."""
    env = {**BACKEND, "PQTK_FALLBACK_GROUPS": "X25519"}
    control = f"x25519std-{spec.id}"
    harness.start_proxy(build_image(STANDARD[spec.proxy]), control, env)
    assert harness.openssl_client(control, PORT, groups="X25519").negotiated_group == "X25519"

    container = harness.start(image, f"x25519fips-{spec.id}", env=env)
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert "ERROR: the FIPS module does not allow the group X25519" in stderr
    assert "self-test" not in stderr
    assert container.stdout() == ""


def test_the_proxy_refuses_a_native_config_with_x25519(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R34: the proxy process itself is in FIPS mode. The entrypoint check is not the proof."""
    name = {"nginx": "nginx.conf", "haproxy": "haproxy.cfg"}[spec.proxy]
    template = (REPO_ROOT / "images" / spec.proxy / f"{name}.template").read_text()
    assert "${PQTK_GROUPS}" in template
    path = tmp_path / f"{name}.template"
    path.write_text(template.replace("${PQTK_GROUPS}", "X25519"))
    container = harness.start(
        image, f"x25519raw-{spec.id}", env=BACKEND, files={f"/etc/pqtk/{name}.template": path}
    )
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert f"{spec.proxy} refused the config" in stderr
    assert "self-test" not in stderr


def test_a_client_with_x25519_only_is_refused(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """IMG-R34, in TLS 1.3 and TLS 1.2."""
    host = f"fipsx-{spec.id}"
    harness.start_proxy(image, host, BACKEND)
    assert not harness.openssl_client(host, PORT, groups="X25519").ok
    assert not harness.openssl_client(host, PORT, groups="X25519", tls12=True).ok
    # The control: the same client with an approved classical group connects.
    assert harness.openssl_client(host, PORT, groups="secp384r1", tls12=True).ok


def test_a_changed_module_file_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R33: fail closed before the proxy listens."""
    module = f"{modules_dir(image)}/fips.so"
    local = tmp_path / "fips.so"
    probe = harness.start(image, f"copy-{spec.id}", entrypoint="", command=["sleep", "30"])
    docker("cp", f"{probe.name}:{module}", str(local))
    data = bytearray(local.read_bytes())
    data[len(data) // 2] ^= 0x01
    local.write_bytes(bytes(data))
    container = harness.start(image, f"badmod-{spec.id}", env=BACKEND, files={module: local})
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert "ERROR: the FIPS module file" in stderr
    assert "differs from the file of the image build" in stderr
    assert "self-test" not in stderr
    assert container.stdout() == ""


def test_a_config_with_the_default_provider_stops_the_container(
    harness: Harness, spec: ImageSpec, image: str, backend: Container, tmp_path: Path
) -> None:
    """IMG-R33: the provider check fails closed."""
    path = tmp_path / "openssl-fips.cnf"
    path.write_text(
        "openssl_conf = init\n[init]\nproviders = sect\n[sect]\ndefault = d\n[d]\nactivate = 1\n"
    )
    container = harness.start(
        image, f"notfips-{spec.id}", env=BACKEND, files={"/etc/pqtk/openssl-fips.cnf": path}
    )
    assert container.wait(timeout=60) == 1
    stderr = container.stderr()
    assert "ERROR: the OpenSSL FIPS Provider is not active" in stderr
    assert "self-test" not in stderr
    assert container.stdout() == ""


def test_the_canary_stops_a_proxy_that_accepts_x25519(spec: ImageSpec, image: str) -> None:
    """IMG-R33: the canary branch. No config makes a real proxy with the module accept
    X25519, so a stand-in for the proxy check accepts every config."""
    script = (
        "NAME=canary-test SERVER=proxy PQTK_CONFIG=/x; . /usr/share/pqtk/pqtk-lib.sh; "
        'mkdir -p "$RUN_DIR"; fips_canary() { :; }; proxy_check() { return 0; }; '
        "pqtk_fips; echo NOT-STOPPED"
    )
    result = docker("run", "--rm", "--entrypoint", "sh", image, "-c", script, check=False)
    assert result.returncode == 1
    assert "accepted the group X25519, so it is not in FIPS mode" in result.stdout
    assert "NOT-STOPPED" not in result.stdout


def test_a_user_value_of_openssl_conf_is_replaced(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    host = f"userconf-{spec.id}"
    env = {**BACKEND, "OPENSSL_CONF": "/dev/null"}
    container = harness.start_proxy(image, host, env)
    stderr = container.stderr()
    assert "OPENSSL_CONF is set to /dev/null. The FIPS variant replaces it" in stderr
    assert f"{FIPS_MODULE} in FIPS mode" in stderr
    assert not harness.openssl_client(host, PORT, groups="X25519").ok
