"""The pinned image references: one source, pinned by digest."""

import re
from pathlib import Path

import pytest

from pqtk_harness.versions import REPO_ROOT, load_versions, pinned

ARG_DEFAULT = re.compile(r"^ARG (\w+_IMAGE)=(\S+)$", re.MULTILINE)


def dockerfiles() -> list[Path]:
    """Every Dockerfile of the project: the images and the test tools."""
    return sorted(
        [
            REPO_ROOT / "images" / "Dockerfile",
            *(REPO_ROOT / "tools").glob("*/Dockerfile"),
            *(REPO_ROOT / "clients").glob("*/Dockerfile"),
        ]
    )


def test_every_pin_has_a_digest() -> None:
    pins = load_versions()
    assert pins
    for value in pins.values():
        assert re.search(r"@sha256:[0-9a-f]{64}$", value)


def test_a_pin_with_no_digest_is_refused(tmp_path: Path) -> None:
    bad = tmp_path / "versions.env"
    bad.write_text("NGINX_IMAGE=nginx:mainline\n")
    with pytest.raises(ValueError, match="not pinned"):
        load_versions(bad)


def test_dockerfile_arg_defaults_equal_the_versions_file() -> None:
    pins = load_versions()
    assert len(dockerfiles()) >= 2, "a Dockerfile is missing"
    for dockerfile in dockerfiles():
        found = dict(ARG_DEFAULT.findall(dockerfile.read_text()))
        assert found, f"{dockerfile} has no pinned ARG"
        for key, value in found.items():
            assert pins[key] == value, f"{dockerfile}: {key} differs from versions.env"


def test_no_dockerfile_uses_an_unpinned_base() -> None:
    for dockerfile in dockerfiles():
        stages: set[str] = set()
        for line in dockerfile.read_text().splitlines():
            if line.startswith("FROM "):
                words = line.split()
                source = words[1]
                # A stage of the same file is pinned through its own FROM line.
                assert source.startswith("${") or source == "scratch" or source in stages, (
                    f"{dockerfile}: FROM {source} does not use a pinned ARG"
                )
                if len(words) == 4 and words[2] == "AS":
                    stages.add(words[3])


def test_compose_examples_use_the_pinned_images() -> None:
    pins = set(load_versions().values())
    files = sorted((REPO_ROOT / "images").glob("*/compose*.yaml"))
    assert files, "no Compose example found"
    for compose in files:
        for line in compose.read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith("image:") and not stripped.endswith(":dev"):
                assert stripped.removeprefix("image:").strip() in pins, f"{compose}: {stripped}"


def test_the_scheduled_retest_reads_each_pin_with_no_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GEN-R11: the weekly job pulls the current upstream image of each tag."""
    monkeypatch.setenv("PQTK_UNPINNED", "1")
    assert pinned("NGINX_IMAGE") == "nginx:mainline"
    monkeypatch.setenv("PQTK_UNPINNED", "0")
    assert "@sha256:" in pinned("NGINX_IMAGE")
    monkeypatch.delenv("PQTK_UNPINNED")
    assert "@sha256:" in pinned("NGINX_IMAGE")
