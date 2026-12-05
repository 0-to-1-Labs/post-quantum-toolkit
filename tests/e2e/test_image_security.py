"""Security checks on the images themselves (spec 01, security requirements; plan M3.13).

- The image adds a known set of files to the official image, and no key.
- The image runs with no capability, no new privileges, and a read-only root file system.

The TLS 1.0 and TLS 1.1 test is in the profile matrix.
"""

from __future__ import annotations

import json
import subprocess
import tarfile
from pathlib import Path

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import ImageSpec
from pqtk_harness.versions import pinned

TEMPLATE = {
    "nginx": "nginx.conf.template",
    "haproxy": "haproxy.cfg.template",
    "caddy": "Caddyfile.template",
    "envoy": "envoy.yaml.template",
}
KEY_MARKERS = (b"PRIVATE KEY-----", b"BEGIN OPENSSH PRIVATE KEY")


def layer_count(image: str) -> int:
    layers = json.loads(docker("inspect", "-f", "{{json .RootFS.Layers}}", image).stdout)
    assert isinstance(layers, list)
    return len(layers)


def added_files(image: str, base: str, tmp_path: Path) -> dict[str, bytes]:
    """Every regular file in the layers that the image adds to its base image."""
    ours, theirs = layer_count(image), layer_count(base)
    assert ours > theirs, "the image has no layer of its own"
    archive = tmp_path / "image.tar"
    subprocess.run(["docker", "save", "-o", str(archive), image], check=True, timeout=600)
    files: dict[str, bytes] = {}
    with tarfile.open(archive) as outer:
        manifest_file = outer.extractfile("manifest.json")
        assert manifest_file is not None
        layers = json.load(manifest_file)[0]["Layers"]
        assert len(layers) == ours
        for layer in layers[theirs:]:
            blob = outer.extractfile(layer)
            assert blob is not None
            with tarfile.open(fileobj=blob, mode="r:*") as inner:
                for member in inner:
                    if member.isfile():
                        content = inner.extractfile(member)
                        assert content is not None
                        files[member.name.lstrip("./")] = content.read()
                    else:
                        # Directories only. A link or a device in our layers is a surprise.
                        assert member.isdir(), f"{member.name}: not a file or a directory"
    return files


def test_the_image_adds_a_known_set_of_files_and_no_key(
    spec: ImageSpec, image: str, tmp_path: Path
) -> None:
    """IMG-R1 and "no secrets in image layers"."""
    files = added_files(image, pinned(spec.base_pin), tmp_path)
    expected = {
        "usr/local/bin/pqtk-probe",
        "usr/local/bin/pqtk-entrypoint",
        "usr/share/pqtk/LICENSE",
        "usr/share/pqtk/profiles.toml",
        "usr/share/pqtk/pqtk-lib.sh",
        f"etc/pqtk/{TEMPLATE[spec.proxy]}",
    }
    if spec.fips:
        # IMG-R32: the module, its marker file, and the OpenSSL config. Nothing else.
        modules = [name for name in files if name.endswith("/ossl-modules/fips.so")]
        assert len(modules) == 1, sorted(files)
        expected |= {modules[0], "usr/share/pqtk/fips-module", "etc/pqtk/openssl-fips.cnf"}
    assert set(files) == expected
    for name, content in files.items():
        for marker in KEY_MARKERS:
            assert marker not in content, f"{name} holds a private key"


def test_the_image_runs_with_no_capability_and_a_read_only_root(
    harness: Harness, spec: ImageSpec, image: str, backend: Container
) -> None:
    """IMG-R7. The image writes below /tmp only."""
    host = f"hardened-{spec.id}"
    container = harness.start(
        image,
        host,
        env={"PQTK_BACKEND": "backend:80"},
        docker_args=[
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp:mode=1777",  # noqa: S108  (a path in the container)
        ],
    )  # fmt: skip
    container.wait_for_stderr("self-test PASS")
    harness.wait_tls(host, 8443)
    assert harness.curl(f"https://{host}:8443/").status == 200
    assert harness.openssl_client(host, 8443).negotiated_group == "X25519MLKEM768"
