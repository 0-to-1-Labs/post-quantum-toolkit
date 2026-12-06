"""The fallback monitor against real proxy logs (plan M5.7, M5.9, M5.11, M5.13).

The replay test is the Compose example: `pqtk-nginx` writes its access log to
a shared volume, and the monitor reads it as a sidecar.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pqtk_harness import Container, Harness, names
from pqtk_harness.harness import compose, docker
from pqtk_harness.images import HAPROXY, NGINX, ImageSpec
from pqtk_harness.versions import REPO_ROOT, pinned

EXAMPLE = REPO_ROOT / "images" / "nginx" / "compose.monitor.yaml"
MIX = REPO_ROOT / "tools" / "mix.sh"
MONITOR = f"/{names.MONITOR_BIN}"
PORT = 8443


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class Example:
    def __init__(self, project: str, metrics_port: int) -> None:
        self.project = project
        self.metrics_port = metrics_port
        self.network = f"{project}_default"

    def compose(self, *args: str, check: bool = True) -> str:
        return compose("-f", str(EXAMPLE), "-p", self.project, *args, check=check)

    def monitor(self, *args: str) -> str:
        return self.compose("exec", "-T", "pqtk-monitor", MONITOR, *args)

    def report(self) -> dict[str, Any]:
        out = self.monitor(
            "report", "--db", "/data/monitor.db", "--since", "1h", "--format", "json"
        )
        loaded = json.loads(out)
        assert isinstance(loaded, dict)
        return loaded

    def metrics(self) -> str:
        return subprocess.run(
            ["curl", "-s", "--max-time", "10", f"http://127.0.0.1:{self.metrics_port}/metrics"],
            capture_output=True, text=True, check=True,
        ).stdout  # fmt: skip


@pytest.fixture(scope="module")
def example(nginx_image: str, monitor_image: str) -> Iterator[Example]:
    active = Example(f"{names.PREFIX}t-{uuid.uuid4().hex[:8]}", free_port())
    settings = {
        "PQTK_EXAMPLE_PORT": str(free_port()),
        "PQTK_MONITOR_PORT": str(active.metrics_port),
    }
    os.environ.update(settings)
    try:
        active.compose("up", "-d", "--no-build")
        deadline = time.monotonic() + 60
        while "self-test" not in active.compose("logs", "--no-log-prefix", "pqtk-nginx"):
            assert time.monotonic() < deadline, active.compose("logs")
            time.sleep(0.5)
        yield active
    finally:
        active.compose("down", "-v", "--remove-orphans", check=False)
        for key in settings:
            os.environ.pop(key, None)


def wait_total(example: Example, expected: int) -> dict[str, Any]:
    deadline = time.monotonic() + 30
    while True:
        report = example.report()
        if report["total"] == expected:
            return report
        assert report["total"] < expected, report
        assert time.monotonic() < deadline, report
        time.sleep(0.5)


def test_a_known_mix_of_handshakes_gives_the_same_shares_in_the_report(example: Example) -> None:
    """70 hybrid and 30 classical connections: the report shows 70% and 30%."""
    out = subprocess.run(
        [str(MIX), example.network, f"pqtk-nginx:{PORT}", "70", "30"],
        capture_output=True, text=True, timeout=600, check=False,
    )  # fmt: skip
    assert out.returncode == 0, out.stdout + out.stderr
    report = wait_total(example, 100)
    classes = {c["class"]: (c["count"], c["percent"]) for c in report["classes"]}
    assert classes == {
        "hybrid": (70, 70.0),
        "pq": (0, 0.0),
        "classical": (30, 30.0),
        "unknown": (0, 0.0),
    }
    groups = {g["group"]: g["count"] for g in report["groups"]}
    assert groups == {"X25519MLKEM768": 70, "secp384r1": 30}
    assert report["readiness"]["ready"] is False
    assert report["lines_malformed"] == 0
    # All test clients are on one Docker network: one client network in the list.
    (client,) = report["top_classical_clients"]
    assert client["count"] == 30
    assert client["client"].endswith(".0/24")
    assert client["service"] == "web"
    # The certificate of the example is ECDSA: every connection has a classical signature.
    signatures = {c["class"]: c["count"] for c in report["certificate_signatures"]}
    assert signatures["classical"] == 100
    assert signatures["pq"] == 0


def test_the_table_report_and_the_exposure_report(example: Example) -> None:
    wait_total(example, 100)
    table = example.monitor("report", "--db", "/data/monitor.db", "--since", "1h")
    assert "total: 100" in table
    assert "verdict: not ready" in table
    exposure = example.monitor("exposure", "--db", "/data/monitor.db", "--since", "7d")
    assert "service: web" in exposure
    assert "classical: 30 of 100 (30%)" in exposure
    assert "limit: Traffic before the data start is unknown" in exposure
    # MON-R19: plain words, with no condition and no future event.
    note = "note: a classical connection is not protected: it has no protection against an attack"
    assert note in exposure
    assert "quantum" not in exposure.lower()


def test_the_metrics_endpoint_of_the_sidecar(example: Example) -> None:
    wait_total(example, 100)
    page = example.metrics()
    assert (
        'pqtk_tls_handshakes_total{class="hybrid",group="X25519MLKEM768",tls_version="1.3"} 70'
        in page
    )
    assert (
        'pqtk_tls_handshakes_total{class="classical",group="secp384r1",tls_version="1.3"} 30'
        in page
    )
    assert 'pqtk_tls_cert_signatures_total{class="classical"} 100' in page
    assert 'pqtk_monitor_lines_total{result="malformed"} 0' in page
    clients = [line for line in page.splitlines() if line.startswith("pqtk_tls_classical_clients{")]
    assert len(clients) == 1


def test_a_restart_of_the_monitor_keeps_the_counts(example: Example) -> None:
    wait_total(example, 100)
    example.compose("restart", "pqtk-monitor")
    time.sleep(2)
    assert wait_total(example, 100)["total"] == 100


# -- Batch mode on the log of a container -------------------------------------


def batch_report(
    container: Container, monitor_image: str, command: str = "report"
) -> dict[str, Any]:
    """Pipe the access log of a container into the monitor: the one-shot batch mode."""
    out = docker(
        "run", "--rm", "-i", monitor_image, command, "--input", "-", "--since", "1h",
        "--format", "json",
        stdin=container.stdout(),
    ).stdout  # fmt: skip
    loaded = json.loads(out)
    assert isinstance(loaded, dict)
    return loaded


def requests(harness: Harness, host: str, count: int, *curl: str) -> None:
    script = (
        f"i=0; while [ $i -lt {count} ]; do "
        f"curl -sk -o /dev/null --max-time 10 {' '.join(curl)} https://{host}:{PORT}/ || exit 1; "
        "i=$((i+1)); done"
    )
    docker(
        "run", "--rm", "--network", harness.network, harness.toolbox_image, "sh", "-c", script
    )  # fmt: skip


def test_an_ml_dsa_certificate_reports_one_hundred_percent_pq_signatures(
    harness: Harness, backend: Container, nginx_image: str, monitor_image: str
) -> None:
    """MON-R16, with a real ML-DSA-65 certificate on `pqtk-nginx`."""
    harness.make_cert("mon-mldsa", "-newkey", "ML-DSA-65")
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": "/certs/mon-mldsa.crt",
        "PQTK_KEY": "/certs/mon-mldsa.key",
    }
    proxy = harness.start_proxy(nginx_image, "mon-mldsa", env)
    requests(harness, "mon-mldsa", 12)
    time.sleep(1)
    report = batch_report(proxy, monitor_image)
    assert report["total"] == 12
    signatures = {c["class"]: (c["count"], c["percent"]) for c in report["certificate_signatures"]}
    assert signatures["pq"] == (12, 100.0)
    assert signatures["classical"] == (0, 0.0)


def test_two_certificates_give_the_share_of_each_class(
    harness: Harness, backend: Container, nginx_image: str, monitor_image: str
) -> None:
    """Spec 08, Part 3 (plan pki-part-3.md, task P3.5): the measure step of the cutover.
    `pqtk-nginx` has an ML-DSA and a classical certificate (IMG-R40). The log field of
    each connection is true (IMG-R41), so the report counts each class (MON-R16)."""
    host = "mon-two"
    harness.make_pki(host, "mldsa", host)
    harness.make_pki(f"{host}-ec", "classical", host)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_CERT": f"/certs/{host}.crt",
        "PQTK_KEY": f"/certs/{host}.key",
        "PQTK_SECOND_CERT": f"/certs/{host}-ec.crt",
        "PQTK_SECOND_KEY": f"/certs/{host}-ec.key",
    }
    proxy = harness.start_proxy(nginx_image, host, env)
    requests(harness, host, 5, "--sigalgs", "ecdsa_secp384r1_sha384")
    requests(harness, host, 15, "--sigalgs", "mldsa65")
    time.sleep(1)
    report = batch_report(proxy, monitor_image)
    assert report["total"] == 20
    signatures = {c["class"]: (c["count"], c["percent"]) for c in report["certificate_signatures"]}
    assert signatures["classical"] == (5, 25.0)
    assert signatures["pq"] == (15, 75.0)


def test_exposure_lists_only_the_service_with_classical_traffic(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    monitor_image: str,
) -> None:
    """MON-R18, with two services. One is `pqtk-haproxy`: its group spelling is upper case."""
    shop = harness.start_proxy(
        build_image(HAPROXY),
        "mon-shop",
        {"PQTK_BACKEND": "backend:80", "PQTK_SERVICE": "shop", "PQTK_PROFILE": "compat"},
    )
    api = harness.start_proxy(
        build_image(NGINX),
        "mon-api",
        {"PQTK_BACKEND": "backend:80", "PQTK_SERVICE": "api", "PQTK_PROFILE": "compat"},
    )
    requests(harness, "mon-shop", 6)
    requests(harness, "mon-shop", 2, "--curves", "secp384r1")
    requests(harness, "mon-shop", 1, "--curves", "secp384r1", "--tls-max", "1.2")
    requests(harness, "mon-api", 5)
    time.sleep(1)
    lines = shop.stdout() + api.stdout()
    out = docker(
        "run", "--rm", "-i", monitor_image, "exposure", "--input", "-", "--since", "1h",
        "--format", "json",
        stdin=lines,
    ).stdout  # fmt: skip
    exposure = json.loads(out)
    (service,) = exposure["services"]
    assert service["service"] == "shop"
    assert (service["classical_count"], service["total_count"]) == (3, 9)
    assert service["weakest_cipher"] == "ECDHE-ECDSA-AES256-GCM-SHA384 (TLS 1.2)"
    assert service["first_classical"][:10] == service["last_classical"][:10]
    assert exposure["services_with_no_classical_handshake"] == ["api"]
    assert "earlier" in exposure["limit"] or "before the data start" in exposure["limit"]
    assert exposure["data_start"]


def test_a_caddy_log_is_all_unknown(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    monitor_image: str,
) -> None:
    """MON-R15: `pqtk-caddy` cannot log the group. No line counts as hybrid."""
    from pqtk_harness.images import CADDY

    proxy = harness.start_proxy(build_image(CADDY), "mon-caddy", {"PQTK_BACKEND": "backend:80"})
    requests(harness, "mon-caddy", 8)
    time.sleep(1)
    report = batch_report(proxy, monitor_image)
    classes = {c["class"]: c["count"] for c in report["classes"]}
    assert classes == {"hybrid": 0, "pq": 0, "classical": 0, "unknown": 8}
    assert report["unknown_reasons"] == {"no_group": 8}


# -- Stock proxies with the documented log format (MON-R2) --------------------


@pytest.mark.parametrize("server", ["nginx", "haproxy", "envoy"])
def test_the_monitor_reads_a_stock_proxy_with_the_generated_log_format(
    harness: Harness, backend: Container, monitor_image: str, tmp_path: Any, server: str
) -> None:
    """The official image of each proxy, with the log format that `pqtk-config`
    prints. No project image is in this test."""
    from pqtk_config import core, generate
    from tests.e2e import test_config_real as real

    target = next(t for t in real.TARGETS if t.server == server)
    host = f"stock-{server}"
    full = server == "envoy"
    fragment = generate(
        target.server, target.version, target.lib, target.lib_version, "compat",
        fmt="full" if full else "fragment", backend="backend:80",
    )  # fmt: skip
    if server == "haproxy":
        # Put the two documented lines into the frontend, and send the log to stdout.
        log_lines = "".join(f"    {line}\n" for line in core.HAPROXY_LOG_LINES)
        for line in core.HAPROXY_LOG_LINES:
            assert f"#     {line}" in fragment.text
        rest = real.HAPROXY_REST.replace(
            '    bind :8443 ssl crt "@test/main"\n',
            '    bind :8443 ssl crt "@test/main"\n    log stdout format raw local0 info\n'
            + log_lines,
        )
        config = tmp_path / "haproxy.cfg"
        config.write_text("global\n" + fragment.text + rest)
        container = harness.start(
            pinned(target.pin),
            host,
            files={"/usr/local/etc/haproxy/haproxy.cfg": config},
            docker_args=["--user", "101:101"],
        )
        harness.wait_tls(host, PORT)
    else:
        container = real.start(harness, target, fragment, tmp_path, host)
    requests(harness, host, 7)
    requests(harness, host, 3, "--curves", "secp384r1")
    # Envoy writes its access log in batches, at most 10 seconds late.
    deadline = time.monotonic() + 20
    while True:
        found = [line for line in container.stdout().splitlines() if line.startswith("{")]
        if len(found) >= 10 or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    time.sleep(1)
    lines = "\n".join(line for line in container.stdout().splitlines() if line.startswith("{"))
    out = docker(
        "run", "--rm", "-i", monitor_image, "report", "--input", "-", "--since", "1h",
        "--format", "json",
        stdin=lines,
    ).stdout  # fmt: skip
    report = json.loads(out)
    classes = {c["class"]: c["count"] for c in report["classes"]}
    # Stock HAProxy also logs a handshake with no request: the readiness check
    # of this test is such a connection. It is a real hybrid connection.
    extra = 0 if server != "haproxy" else classes["hybrid"] - 7
    assert 0 <= extra <= 3, lines
    assert classes == {"hybrid": 7 + extra, "pq": 0, "classical": 3, "unknown": 0}, lines
    # One canonical name for the three spellings: secp384r1, SECP384R1, P-384.
    assert {g["group"] for g in report["groups"]} == {"X25519MLKEM768", "secp384r1"}
    # A stock proxy has no certificate signature field: "not available", never zero.
    assert report["certificate_signatures"] is None
    assert report["lines_malformed"] == 0
