"""Fixtures for the end-to-end tests. They need Docker."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness, images, names
from pqtk_harness.harness import docker
from pqtk_harness.images import ImageSpec
from pqtk_harness.versions import REPO_ROOT, pinned

SKIP_BUILD = names.ENV_PREFIX + "SKIP_BUILD"
# Image ids that exist already and that a test run must not build again.
PREBUILT = names.ENV_PREFIX + "PREBUILT"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if "tests/e2e/" in item.nodeid:
            item.add_marker(pytest.mark.e2e)


@pytest.fixture(scope="module")
def harness(probe_image: str) -> Iterator[Harness]:
    """Every harness runs the probe, so the probe image exists before the first test."""
    with Harness(probe_image=probe_image) as active:
        yield active


def _build(target: str, tag: str, *build_args: str) -> str:
    if os.environ.get(SKIP_BUILD) != "1":
        extra = [part for arg in build_args for part in ("--build-arg", arg)]
        docker(
            "build", "-q", "-f", str(REPO_ROOT / "images" / "Dockerfile"),
            "--target", target, *extra, "-t", tag, str(REPO_ROOT),
            timeout=1800,
        )  # fmt: skip
    return tag


@pytest.fixture(scope="session")
def probe_image() -> str:
    """Build the probe image (a static binary in an empty image)."""
    return _build("probe", os.environ.get(names.ENV_PREFIX + "PROBE_IMAGE", names.PROBE_IMAGE))


@pytest.fixture(scope="session")
def monitor_image(probe_image: str) -> str:
    """Build the monitor image (a static binary in an empty image)."""
    return _build("monitor", names.MONITOR_IMAGE)


@pytest.fixture(scope="session")
def nginx_image(build_image: Callable[[ImageSpec], str]) -> str:
    """Build the pqtk-nginx image."""
    return build_image(images.NGINX)


@pytest.fixture(scope="session")
def build_image(probe_image: str) -> Callable[[ImageSpec], str]:
    """Build one proxy image on demand, once per test session. Return its tag."""
    built: dict[str, str] = {}
    prebuilt = set(filter(None, os.environ.get(PREBUILT, "").split(",")))

    def build(spec: ImageSpec) -> str:
        if spec.id in prebuilt:
            # The release workflow pulled this image by digest. Test that one (IMG-R29).
            return spec.tag
        if spec.id not in built:
            base = f"{spec.build_arg}={pinned(spec.base_pin)}"
            built[spec.id] = _build(spec.target, spec.tag, base)
        return built[spec.id]

    return build


@pytest.fixture(params=(*images.IMAGES, *images.FIPS_IMAGES), ids=lambda spec: spec.id)
def spec(request: pytest.FixtureRequest) -> ImageSpec:
    """Each of the four proxy images, on its first release line."""
    selected: ImageSpec = request.param
    return selected


@pytest.fixture
def image(spec: ImageSpec, build_image: Callable[[ImageSpec], str]) -> str:
    """The tag of the image under test."""
    return build_image(spec)


@pytest.fixture(scope="module")
def backend(harness: Harness) -> Iterator[Container]:
    """The sample HTTP backend: the official nginx image with its default page."""
    yield harness.start(pinned("NGINX_IMAGE"), "backend", certs=False)


def _build_tool(directory: str, tag: str, *build_args: str) -> str:
    if os.environ.get(SKIP_BUILD) != "1":
        extra = [part for arg in build_args for part in ("--build-arg", arg)]
        context = REPO_ROOT / "tools" / directory
        docker("build", "-q", "-f", str(context / "Dockerfile"), *extra, "-t", tag, str(context),
               timeout=1800)  # fmt: skip
    return tag


@pytest.fixture(scope="session")
def ansible_image(probe_image: str) -> str:
    """Build the Ansible controller of the SSH tests (specs/07)."""
    return _build_tool("ansible-controller", names.ANSIBLE_IMAGE, f"PROBE={probe_image}")


@pytest.fixture(scope="session")
def ssh_host_image() -> Callable[[str], str]:
    """Build the test host of one distribution on demand. ``name`` is for example ``rocky9``."""
    built: dict[str, str] = {}

    def build(name: str) -> str:
        if name not in built:
            base = pinned(f"SSH_HOST_{name.upper()}_IMAGE")
            built[name] = _build_tool("ssh-host", f"{names.SSH_HOST_IMAGE}-{name}", f"BASE={base}")
        return built[name]

    return build
