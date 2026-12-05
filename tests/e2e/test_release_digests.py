"""The second channel for the release digests (IMG-R37): tools/release/digests.sh.

The script runs in the pinned nginx image, which has OpenSSL 3.5. The key is an
SLH-DSA key. `crane` is a stand-in here: the test proves the comparison, not a registry.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.versions import REPO_ROOT, pinned

SCRIPT = REPO_ROOT / "tools" / "release" / "digests.sh"
GOOD = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
ARCHIVE = b"an archive of a release\n"


@pytest.fixture(scope="module")
def box(harness: Harness, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Container]:
    """A container with the script, a release file, and a stand-in for crane."""
    tmp = tmp_path_factory.mktemp("digests")
    archive = tmp / "pqtk-probe.tar.gz"
    archive.write_bytes(ARCHIVE)
    crane = tmp / "crane"
    # The Docker Hub copy of the tag `moved` has another digest.
    crane.write_text(
        f'#!/bin/sh\ncase "$2" in docker.io/*:moved) echo {OTHER} ;; *) echo {GOOD} ;; esac\n'
    )
    crane.chmod(0o755)
    container = harness.start(
        pinned("NGINX_IMAGE"),
        "digests",
        certs=False,
        entrypoint="",
        command=["sleep", "600"],
        files={
            "/tmp/digests.sh": SCRIPT,  # noqa: S108
            "/tmp/pqtk-probe.tar.gz": archive,  # noqa: S108
            "/tmp/crane": crane,  # noqa: S108
        },
        docker_args=["--user", "0", "--workdir", "/tmp"],  # noqa: S108
    )
    yield container


def run(box: Container, script: str) -> tuple[int, str]:
    result = box.exec("sh", "-c", f"cd /tmp && CRANE=/tmp/crane {script}", check=False)
    return result.returncode, result.stdout


def write_digests(box: Container, *lines: str) -> None:
    text = "\\n".join(lines) + "\\n"
    assert run(box, f"printf '{text}' > DIGESTS")[0] == 0


def file_line() -> str:
    return "file pqtk-probe.tar.gz sha256:" + hashlib.sha256(ARCHIVE).hexdigest()


def image_line(tag: str) -> str:
    return f"image ghcr.io/o/pqtk-nginx docker.io/o/pqtk-nginx {tag} {GOOD}"


def test_sign_and_verify_with_an_slh_dsa_key(box: Container) -> None:
    code, out = run(box, "sh digests.sh keygen key.pem pub.pem")
    assert code == 0, out
    assert "public key fingerprint" in out
    assert run(box, "openssl pkey -in key.pem -noout -text | head -n 1")[1].startswith(
        "SLH-DSA-SHA2-256s"
    )
    # The private key is readable by its owner only.
    assert run(box, "stat -c %a key.pem")[1].strip() == "600"
    write_digests(box, image_line("1.31.10-openssl3.5.9-pqtk1"), file_line())
    code, out = run(box, "sh digests.sh sign DIGESTS key.pem")
    assert code == 0, out
    # FIPS 205, table 2: a signature of this parameter set has 29,792 bytes.
    assert run(box, "stat -c %s DIGESTS.sig")[1].strip() == "29792"
    code, out = run(box, "sh digests.sh verify DIGESTS pub.pem")
    assert code == 0, out
    assert "the signature of DIGESTS is good" in out
    # The command that the docs give a user, with no script.
    code, out = run(
        box, "openssl pkeyutl -verify -in DIGESTS -pubin -inkey pub.pem -sigfile DIGESTS.sig"
    )
    assert code == 0, out


def test_a_changed_digest_fails_the_verification(box: Container) -> None:
    assert run(box, f"sed -i 's/{GOOD}/{OTHER}/' DIGESTS")[0] == 0
    code, out = run(box, "sh digests.sh verify DIGESTS pub.pem")
    assert code == 1
    assert "Do not use these digests" in out


def test_a_second_key_fails_the_verification(box: Container) -> None:
    write_digests(box, file_line())
    assert run(box, "sh digests.sh sign DIGESTS key.pem")[0] == 0
    assert run(box, "sh digests.sh keygen other.pem otherpub.pem")[0] == 0
    assert run(box, "sh digests.sh verify DIGESTS otherpub.pem")[0] == 1
    assert run(box, "sh digests.sh verify DIGESTS pub.pem")[0] == 0


def test_keygen_does_not_replace_a_key(box: Container) -> None:
    code, out = run(box, "sh digests.sh keygen key.pem pub2.pem")
    assert code == 1
    assert "does not replace a key" in out


def test_check_compares_each_line_with_the_registries_and_the_files(box: Container) -> None:
    write_digests(box, "# a comment", image_line("good"), file_line())
    code, out = run(box, "sh digests.sh check DIGESTS")
    assert code == 0, out
    assert "2 lines of DIGESTS equal the registries and the files" in out


def test_check_stops_when_one_registry_has_another_digest(box: Container) -> None:
    """IMG-R30 again, from outside GitHub."""
    write_digests(box, image_line("moved"))
    code, out = run(box, "sh digests.sh check DIGESTS")
    assert code == 1
    assert f"docker.io/o/pqtk-nginx:moved has the digest {OTHER}; DIGESTS says {GOOD}" in out


def test_check_stops_for_a_changed_file_and_for_an_empty_list(box: Container) -> None:
    write_digests(box, "file pqtk-probe.tar.gz sha256:" + "0" * 64)
    code, out = run(box, "sh digests.sh check DIGESTS")
    assert code == 1
    assert "DIGESTS says sha256:" + "0" * 64 in out
    write_digests(box, "# nothing")
    assert run(box, "sh digests.sh check DIGESTS")[0] == 1
