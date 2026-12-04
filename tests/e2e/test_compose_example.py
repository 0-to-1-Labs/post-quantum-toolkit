"""The Compose example of each image (IMG-R14). This is the demo as a test."""

from __future__ import annotations

import json
import socket
import time
import uuid
from collections.abc import Iterator

import pytest

from collections.abc import Callable

from dk_harness import names, parse_s_client
from dk_harness.harness import compose, docker
from dk_harness.images import IMAGES, ImageSpec
from dk_harness.schema import validate_access_log
from dk_harness.versions import REPO_ROOT, pinned


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class Example:
    def __init__(self, spec: ImageSpec, project: str, port: int) -> None:
        self.spec = spec
        self.service = spec.name
        self.file = REPO_ROOT / "images" / spec.proxy / "compose.yaml"
        self.project = project
        self.port = port
        self.network = f"{project}_default"

    def compose(self, *args: str, check: bool = True) -> str:
        return compose("-f", str(self.file), "-p", self.project, *args, check=check)

    def logs(self) -> str:
        return self.compose("logs", "--no-log-prefix", self.service)


@pytest.fixture(scope="module", params=IMAGES, ids=lambda spec: spec.id)
def example(
    request: pytest.FixtureRequest, build_image: Callable[[ImageSpec], str]
) -> Iterator[Example]:
    import os

    spec: ImageSpec = request.param
    build_image(spec)
    active = Example(spec, f"{names.PREFIX}t-{uuid.uuid4().hex[:8]}", free_port())
    os.environ["DK_EXAMPLE_PORT"] = str(active.port)
    try:
        active.compose("up", "-d", "--no-build")
        deadline = time.monotonic() + 60
        while "self-test" not in active.logs() and time.monotonic() < deadline:
            time.sleep(0.5)
        yield active
    finally:
        active.compose("down", "-v", "--remove-orphans", check=False)
        os.environ.pop("DK_EXAMPLE_PORT", None)


def test_the_self_test_line(example: Example) -> None:
    lines = [line for line in example.logs().splitlines() if "self-test" in line]
    assert len(lines) == 1, example.logs()
    assert "self-test PASS" in lines[0]
    assert "profile compat, group X25519MLKEM768" in lines[0]


def test_the_probe_reads_the_hybrid_group(example: Example, probe_image: str) -> None:
    out = docker(
        "run", "--rm", "--network", example.network, probe_image,
        "tls", f"{example.service}:8443", "--json",
    ).stdout  # fmt: skip
    assert json.loads(out)["negotiated_group"] == "X25519MLKEM768"


def test_openssl_reads_the_hybrid_group(example: Example) -> None:
    out = docker(
        "run", "--rm", "-i", "--network", example.network, pinned("NGINX_IMAGE"),
        "openssl", "s_client", "-connect", f"{example.service}:8443", "-brief",
        check=False,
    ).stdout  # fmt: skip
    assert parse_s_client(out).negotiated_group == "X25519MLKEM768"


def test_a_request_returns_200_and_the_last_log_line_has_the_group(example: Example) -> None:
    out = docker(
        "run", "--rm", "--network", example.network, pinned("NGINX_IMAGE"),
        "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
        f"https://{example.service}:8443/",
    ).stdout  # fmt: skip
    assert out.strip() == "200"
    time.sleep(0.5)
    json_lines = [line for line in example.logs().splitlines() if line.startswith("{")]
    last = json.loads(json_lines[-1])
    validate_access_log(last)
    assert last["tls_group"] == ("X25519MLKEM768" if example.spec.logs_group else None)
    assert last["status"] == 200


def test_the_published_port_is_on_localhost_only(example: Example) -> None:
    ports = example.compose("port", example.service, "8443").strip()
    assert ports == f"127.0.0.1:{example.port}"
