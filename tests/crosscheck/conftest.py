"""Fixtures for the pqcscan cross-check. They need Docker and the network."""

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
        if "tests/crosscheck/" in item.nodeid:
            item.add_marker(pytest.mark.crosscheck)


@pytest.fixture(scope="module")
def harness() -> Iterator[Harness]:
    with Harness() as active:
        yield active


def _build(dockerfile: str, context: str, tag: str, *extra: str) -> str:
    if os.environ.get(SKIP_BUILD) != "1":
        docker(
            "build", "-q", "-f", str(REPO_ROOT / dockerfile), *extra, "-t", tag,
            str(REPO_ROOT / context),
            timeout=2400,
        )  # fmt: skip
    return tag


@pytest.fixture(scope="session")
def probe_image() -> str:
    return _build("images/nginx/Dockerfile", ".", names.PROBE_IMAGE, "--target", "probe")


@pytest.fixture(scope="session")
def nginx_image(probe_image: str) -> str:
    return _build("images/nginx/Dockerfile", ".", names.NGINX_IMAGE, "--target", "nginx")


@pytest.fixture(scope="session")
def pqcscan_image() -> str:
    """Build pqcscan from its pinned commit."""
    return _build("tools/pqcscan/Dockerfile", "tools/pqcscan", names.PQCSCAN_IMAGE)
