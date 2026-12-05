"""The recipes and Zeek against the same data as the monitor (plan M5.10, M5.12)."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from typing import Any

import pytest

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.versions import REPO_ROOT, pinned

MIXED = REPO_ROOT / "tests" / "fixtures" / "logs" / "mixed.log"
RECIPES = REPO_ROOT / "recipes"
SERIES = re.compile(
    r'^pqtk_tls_handshakes_total\{class="(\w+)",group="([^"]+)",tls_version="([^"]+)"\} (\d+)'
)


def monitor_report(monitor_image: str, text: str, *more: str) -> dict[str, Any]:
    out = docker(
        "run", "--rm", "-i", monitor_image, "report", "--input", "-", "--since", "2026-12-01",
        "--format", "json", *more,
        stdin=text,
    ).stdout  # fmt: skip
    loaded = json.loads(out)
    assert isinstance(loaded, dict)
    return loaded


def by_class_and_group(page: str) -> tuple[Counter[str], Counter[str]]:
    classes: Counter[str] = Counter()
    groups: Counter[str] = Counter()
    for line in page.splitlines():
        match = SERIES.match(line)
        if match:
            classes[match.group(1)] += int(match.group(4))
            groups[match.group(2)] += int(match.group(4))
    return classes, groups


def put(harness: Harness, volume: str, name: str, text: str) -> None:
    docker(
        "run", "--rm", "-i", "-v", f"{volume}:/logs", harness.toolbox_image,
        "sh", "-c", f"cat > /logs/{name}",
        stdin=text,
    )  # fmt: skip


RECIPE = {
    "vector": ("VECTOR_IMAGE", RECIPES / "vector" / "vector.yaml", "vector.yaml", 9598),
    "fluent-bit": ("FLUENT_BIT_IMAGE", RECIPES / "fluent-bit" / "fluent-bit.yaml", "fb.yaml", 2021),
}


@pytest.mark.parametrize("tool", ["vector", "fluent-bit"])
def test_a_recipe_counts_the_same_as_the_monitor(
    harness: Harness, monitor_image: str, tool: str
) -> None:
    """MON-R11: real lines of all four images; the totals equal the monitor's totals."""
    pin, recipe, config_name, port = RECIPE[tool]
    expected = monitor_report(monitor_image, MIXED.read_text())
    assert expected["total"] == 24
    volume = harness.make_volume(f"recipe-{tool}")
    put(harness, volume, "access.log", MIXED.read_text())
    put(harness, volume, config_name, recipe.read_text())
    container = harness.start(
        pinned(pin),
        f"recipe-{tool}",
        certs=False,
        command=["--config", f"/logs/{config_name}"],
        docker_args=["-v", f"{volume}:/logs:ro"],
    )
    # The exporter listens on localhost of the container: read it from its network namespace.
    deadline = time.monotonic() + 60
    while True:
        page = docker(
            "run", "--rm", "--network", f"container:{container.name}", harness.toolbox_image,
            "curl", "-s", "--max-time", "5", f"http://127.0.0.1:{port}/metrics",
            check=False,
        ).stdout  # fmt: skip
        classes, groups = by_class_and_group(page)
        if sum(classes.values()) >= expected["total"]:
            break
        assert time.monotonic() < deadline, page + container.logs()
        time.sleep(1)
    assert dict(classes) == {c["class"]: c["count"] for c in expected["classes"] if c["count"]}
    assert dict(groups) == {g["group"]: g["count"] for g in expected["groups"]}
    # A caddy line has no group: it is unknown in the recipe also.
    assert classes["unknown"] == 6
    assert classes["hybrid"] == 9


def test_the_alert_rules_pass_promtool() -> None:
    rules = (RECIPES / "grafana" / "alerts.yaml").read_text()
    out = docker(
        "run", "--rm", "-i", "--entrypoint", "sh", pinned("PROMETHEUS_IMAGE"), "-c",
        "cat > /tmp/alerts.yaml && promtool check rules /tmp/alerts.yaml",
        stdin=rules,
    ).stdout  # fmt: skip
    assert "SUCCESS: 4 rules found" in out


# -- Zeek passive mode (MON-R17) ----------------------------------------------


def curl_loop(harness: Harness, host: str, count: int, *options: str) -> None:
    script = (
        f"i=0; while [ $i -lt {count} ]; do "
        f"curl -sk -o /dev/null --max-time 10 {' '.join(options)} https://{host}:8443/ || exit 1; "
        "i=$((i+1)); done"
    )
    docker("run", "--rm", "--network", harness.network, harness.toolbox_image, "sh", "-c", script)


@pytest.mark.parametrize("form", ["json", "tsv"])
def test_the_zeek_report_equals_the_proxy_log_report(
    harness: Harness, backend: Container, nginx_image: str, monitor_image: str, form: str
) -> None:
    """Zeek watches the wire next to `pqtk-nginx`. Both inputs give the same shares."""
    host = f"zeek-{form}"
    # `compat`: the test needs classical connections to count.
    env = {"PQTK_BACKEND": "backend:80", "PQTK_PROFILE": "compat"}
    proxy = harness.start_proxy(nginx_image, host, env)
    json_option = ["LogAscii::use_json=T"] if form == "json" else []
    zeek = harness.start(
        pinned("ZEEK_IMAGE"),
        f"zeekwatch-{form}",
        certs=False,
        network=f"container:{proxy.name}",
        command=["zeek", "-C", "-i", "eth0", *json_option],
        docker_args=["--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "-w", "/tmp/zeek"],  # noqa: S108
    )
    time.sleep(6)  # Zeek needs some seconds before it captures
    curl_loop(harness, host, 7)
    curl_loop(harness, host, 2, "--curves", "secp384r1")
    curl_loop(harness, host, 1, "--curves", "secp384r1", "--tls-max", "1.2")
    time.sleep(3)
    docker("stop", "-t", "20", zeek.name)
    ssl_log = docker("cp", f"{zeek.name}:/tmp/zeek/ssl.log", "-").stdout
    # `docker cp -` gives a tar archive: take the text after the header block.
    start = ssl_log.index("{" if form == "json" else "#separator")
    text = ssl_log[start:].split("\x00", 1)[0]

    from_zeek = monitor_report(monitor_image, text, "--input-format", "zeek")
    from_proxy = monitor_report(monitor_image, proxy.stdout())
    assert from_proxy["total"] == 10
    assert from_zeek["total"] == 10, text
    assert from_zeek["classes"] == from_proxy["classes"]
    assert from_zeek["groups"] == from_proxy["groups"]
    assert from_zeek["lines_malformed"] == 0
    # Zeek's log has no certificate signature: "not available", never zero.
    assert from_zeek["certificate_signatures"] is None
    assert from_proxy["certificate_signatures"] is not None
