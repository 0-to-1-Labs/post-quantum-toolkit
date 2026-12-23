"""Spec 04, Part 4: the example admission policy. The API server of a kind cluster decides.

The policy needs the Gateway API CRDs only: no controller runs here, because admission
happens before a controller sees the object.
"""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest

from pqtk_harness.k8s import Cluster

GATEWAY = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: {name}}}
spec:
  gatewayClassName: {cls}
  listeners:
    - name: plain
      protocol: HTTP
      port: 80
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs: [{{name: site-tls}}]
{options}
"""
GOOD = """        options:
          kgateway.dev/ecdh-curves: "X25519MLKEM768,X25519"
          kgateway.dev/min-tls-version: "1.3"
"""


@pytest.fixture(scope="module")
def cluster() -> Iterator[Cluster]:
    with Cluster() as made:
        made.tools(
            "sh /k8s/recipes/_shared/gateway-api.sh"
            " && kubectl apply -f /k8s/policies/kgateway-pq-listener.yaml"
        )
        # The API server needs a moment before a new policy and its binding are active.
        warmup = GATEWAY.format(name="warmup", cls="kgateway", options="")
        for _ in range(60):
            run = made.tools("kubectl apply --dry-run=server -f -", check=False, stdin=warmup)
            if run.returncode != 0:
                break
            time.sleep(1)
        yield made


def apply(cluster: Cluster, name: str, cls: str, options: str) -> tuple[int, str]:
    run = cluster.tools(
        "kubectl apply -f - 2>&1",
        check=False, stdin=GATEWAY.format(name=name, cls=cls, options=options),
    )  # fmt: skip
    return run.returncode, run.stdout


def test_a_listener_with_no_tls_options_is_refused(cluster: Cluster) -> None:
    code, out = apply(cluster, "none", "kgateway", "")
    assert code != 0 and "kgateway.dev/min-tls-version" in out, out


def test_a_listener_below_tls_13_or_with_a_classical_group_first_is_refused(
    cluster: Cluster,
) -> None:
    old = GOOD.replace('"1.3"', '"1.2"')
    code, out = apply(cluster, "old", "kgateway", old)
    assert code != 0 and "kgateway.dev/min-tls-version" in out, out
    classical = GOOD.replace("X25519MLKEM768,X25519", "X25519,X25519MLKEM768")
    code, out = apply(cluster, "classical", "kgateway", classical)
    assert code != 0 and "X25519MLKEM768 first" in out, out


def test_a_listener_with_the_settings_is_accepted(cluster: Cluster) -> None:
    code, out = apply(cluster, "good", "kgateway", GOOD)
    assert code == 0, out


def test_a_gateway_of_another_class_is_not_in_the_scope(cluster: Cluster) -> None:
    """The limit of the example: one rule covers one controller."""
    code, out = apply(cluster, "other", "eg", "")
    assert code == 0, out
