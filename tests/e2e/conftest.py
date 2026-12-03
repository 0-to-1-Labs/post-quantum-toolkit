"""Fixtures for the end-to-end tests. They need Docker."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from dk_harness import Harness, names
from dk_harness.harness import docker
from dk_harness.versions import REPO_ROOT

SKIP_BUILD = names.ENV_PREFIX + "SKIP_BUILD"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if "tests/e2e/" in item.nodeid:
            item.add_marker(pytest.mark.e2e)


@pytest.fixture(scope="module")
def harness() -> Iterator[Harness]:
    with Harness() as active:
        yield active


def _build(target: str, tag: str) -> str:
    if os.environ.get(SKIP_BUILD) != "1":
        docker(
            "build", "-q", "-f", str(REPO_ROOT / "images" / "nginx" / "Dockerfile"),
            "--target", target, "-t", tag, str(REPO_ROOT),
            timeout=1800,
        )  # fmt: skip
    return tag


@pytest.fixture(scope="session")
def probe_image() -> str:
    """Build the probe image (a static binary in an empty image)."""
    return _build("probe", os.environ.get(names.ENV_PREFIX + "PROBE_IMAGE", names.PROBE_IMAGE))


@pytest.fixture(scope="session")
def nginx_image(probe_image: str) -> str:
    """Build the dk-nginx image."""
    return _build("nginx", os.environ.get(names.ENV_PREFIX + "NGINX_IMAGE", names.NGINX_IMAGE))
