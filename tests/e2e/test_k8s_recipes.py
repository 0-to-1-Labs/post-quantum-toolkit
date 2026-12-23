"""Spec 04, Part 1: the controller recipes (K8S-R1, K8S-R9, K8S-R11).

Each recipe is a directory of `k8s/recipes/`. The test installs the controller in its own
kind cluster, makes a Gateway with an HTTPS listener, and compares real handshakes with
the `[result]` table of `recipe.toml`: first with no setting, then with the recipe.

A controller install pulls large images, so these tests run only with PQTK_K8S_RECIPES=1
(the weekly job). The audit runs against the same Gateway (K8S-R6).
"""

from __future__ import annotations

import json
import os
import time
import tomllib
from collections.abc import Iterator
from typing import Any

import pytest

from pqtk_harness import Harness, names
from pqtk_harness.harness import CERT_DIR, docker
from pqtk_harness.k8s import Cluster
from pqtk_harness.versions import REPO_ROOT, pinned

RECIPES = REPO_ROOT / "k8s" / "recipes"
NAMES = sorted(path.parent.name for path in RECIPES.glob("*/recipe.toml"))
WEB = f"{names.PREFIX}-test-web:dev"
AUDIT_IMAGE = f"{names.PREFIX}-audit:dev"
HOST = "gw.example"
ENV = names.ENV_PREFIX + "K8S_RECIPES"

pytestmark = pytest.mark.skipif(
    os.environ.get(ENV) != "1", reason=f"controller recipes run with {ENV}=1"
)

WORKLOAD = f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: app}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: app}}}}
  template:
    metadata: {{labels: {{app: app}}}}
    spec:
      containers:
        - {{name: web, image: "{WEB}", imagePullPolicy: Never}}
---
apiVersion: v1
kind: Service
metadata: {{name: app}}
spec:
  selector: {{app: app}}
  ports: [{{port: 80}}]
"""
GATEWAY = f"""
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: edge}}
spec:
  gatewayClassName: CLASS
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      hostname: {HOST}
      tls:
        mode: Terminate
        certificateRefs: [{{name: site-tls}}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{name: app}}
spec:
  parentRefs: [{{name: edge}}]
  hostnames: [{HOST}]
  rules:
    - backendRefs: [{{name: app, port: 80}}]
"""


class Rig:
    def __init__(self, cluster: Cluster, recipe: dict[str, Any], name: str) -> None:
        self.cluster, self.recipe, self.name = cluster, recipe, name
        self.target = ""

    @property
    def recipe_host(self) -> str:
        """The server name that the recipe covers: the Gateway listener, or an Ingress."""
        return str(self.recipe["test"].get("recipe_host", HOST))

    @property
    def ingress_only(self) -> bool:
        return bool(self.recipe["test"].get("ingress_only"))

    @property
    def default_host(self) -> str:
        """The server name of the listener that exists before the recipe."""
        return self.recipe_host if self.ingress_only else HOST

    def shake(self, *args: str, host: str = HOST) -> dict[str, Any]:
        return self.cluster.probe("tls", self.target, "--sni", host, *args)[1]

    def accepts_classical(self, host: str = HOST) -> bool:
        """True for a complete classical handshake, False for a TLS alert of the server.
        Another error (a reset while the controller gives the proxy a new config, seen
        2026-12-06 with Contour) is no answer: try again, and fail with the error text."""
        shake: dict[str, Any] = {}
        for _ in range(8):
            shake = self.shake("--mode", "classical-only", host=host)
            if shake.get("ok"):
                return True
            if shake.get("alert") or "fatal alert" in str(shake.get("error")):
                return False
            time.sleep(2)
        raise AssertionError(f"no answer to a classical handshake: {shake.get('error')}")


@pytest.fixture(scope="module", params=NAMES)
def rig(request: pytest.FixtureRequest, harness: Harness, probe_image: str) -> Iterator[Rig]:
    name = request.param
    recipe = tomllib.loads((RECIPES / name / "recipe.toml").read_text())
    docker("pull", "-q", pinned("NGINX_IMAGE"), timeout=600)
    docker("tag", pinned("NGINX_IMAGE"), WEB)
    docker(
        "build", "-q", "-f", str(REPO_ROOT / "images" / "audit" / "Dockerfile"),
        "--build-arg", f"PROBE={probe_image}", "-t", AUDIT_IMAGE, str(REPO_ROOT),
        timeout=1800,
    )  # fmt: skip
    cert = f"recipe-{name}"
    harness.make_cert(cert, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
                      "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}")  # fmt: skip
    config = recipe["test"].get("kind_config", "")
    with Cluster(volumes={harness.cert_volume: CERT_DIR}, config=config) as cluster:
        cluster.load(probe_image, WEB, AUDIT_IMAGE)
        api_host = f"{cluster.name}-control-plane"
        cluster.tools(f"PQTK_API_HOST={api_host} sh /k8s/recipes/{name}/install.sh", timeout=1800)
        cluster.tools(
            f"kubectl create secret tls site-tls --cert={CERT_DIR}/{cert}.crt"
            f" --key={CERT_DIR}/{cert}.key"
        )
        test = recipe["test"]
        made = Rig(cluster, recipe, name)
        if made.ingress_only:
            cluster.apply(WORKLOAD)
            cluster.tools(f"kubectl apply -f /k8s/recipes/{name}/ingress-example.yaml")
        else:
            cluster.apply(WORKLOAD + "---" + GATEWAY.replace("CLASS", test["gateway_class"]))
        cluster.tools("kubectl rollout status deployment/app --timeout=180s")
        wait = (
            f"i=0; until s=$({test['service']} 2>/dev/null) && [ -n "
            + '"$s" ]; do i=$((i+1)); [ $i -gt 120 ] && exit 1; sleep 2; done; echo "$s"'
        )
        service = cluster.tools(wait).stdout.strip().splitlines()[-1]
        made.target = f"{service}.svc:{test['port']}"
        cluster.wait_service(made.target, timeout=180)
        # The proxy answers TCP before the controller gave it the listener and the route.
        for _ in range(60):
            if made.shake(host=made.default_host).get("ok"):
                break
            time.sleep(2)
        yield made


def test_1_the_group_with_no_setting(rig: Rig) -> None:
    """The fact that the recipe starts from. It tells a team whether it needs the recipe."""
    result = rig.recipe["result"]
    shake = rig.shake(host=rig.default_host)
    assert shake.get("negotiated_group") == (result["default_group"] or None), shake
    assert rig.accepts_classical(rig.default_host) is result["default_accepts_classical"]


def test_2_the_recipe_gives_the_hybrid_group_and_refuses_a_classical_client(rig: Rig) -> None:
    """K8S-R1: the negotiated group at the gateway, with the recipe applied."""
    result = rig.recipe["result"]
    if not rig.recipe.get("has_recipe", True):
        # No setting exists for this controller. The fact must stay true: a client with
        # hybrid and PQ groups only cannot connect. A change here means a new recipe.
        shake = rig.shake("--mode", "pq-only")
        assert not shake.get("ok"), shake
        assert not (RECIPES / rig.name / "pq.yaml").exists()
        return
    host = rig.recipe_host
    files = f"-f /k8s/recipes/{rig.name}/pq.yaml"
    if host != HOST and not rig.ingress_only:
        files += f" -f /k8s/recipes/{rig.name}/ingress-example.yaml"
    rig.cluster.tools(rig.recipe["test"].get("apply", f"kubectl apply {files}"), timeout=900)
    # The controller needs a moment to give the proxy its new config.
    for _ in range(30):
        shake = rig.shake(host=host)
        if shake.get("ok") and rig.accepts_classical(host) is result["recipe_accepts_classical"]:
            break
    shake = rig.shake(host=host)
    assert shake["negotiated_group"] == result["recipe_group"], shake
    assert shake["group_class"] == "hybrid" and shake["tls_version"] == "1.3"
    assert rig.accepts_classical(host) is result["recipe_accepts_classical"]
    extra = ["--allow-aes128-tls13"] if result["accepts_aes128_tls13"] else []
    code, check = rig.cluster.probe(
        "check", "--profile", "pq-required", rig.target, "--sni", host, *extra
    )
    assert code == 0, json.dumps(check)[:2000]
    # A request reaches the workload through the controller.
    address, _, port = rig.target.rpartition(":")
    _, page = rig.cluster.run_pod(
        WEB, "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
        "--connect-to", f"{host}:443:{address}:{port}", f"https://{host}/",
    )  # fmt: skip
    assert page.strip() == "200", page
    # Where the recipe is for an Ingress only, the Gateway listener stays as it was.
    if "gateway_accepts_classical_with_recipe" in result:
        assert rig.accepts_classical() is result["gateway_accepts_classical_with_recipe"]


def test_3_the_audit_finds_the_listener_of_the_controller(rig: Rig) -> None:
    """K8S-R6 with a real controller: the Gateway or the Ingress is in the report. Where
    the object has an address in its status, the row has the negotiated group; else the
    row says that the endpoint is not tested. It is never left out."""
    job = "audit-pqtk-audit"
    out = rig.cluster.tools(
        f"helm install audit /charts/pqtk-audit --set image.repository={names.PREFIX}-audit"
        " --set image.tag=dev --set image.pullPolicy=Never >/dev/null && i=0;"
        " while [ $i -lt 240 ]; do"
        f" s=$(kubectl get job {job} -o jsonpath='{{.status.succeeded}}/{{.status.failed}}');"
        ' [ "$s" != / ] && break; i=$((i+1)); sleep 1; done;'
        f" kubectl logs job/{job}"
    ).stdout
    report = json.loads(next(line for line in reversed(out.splitlines()) if line.startswith("{")))
    kind = "Ingress" if rig.ingress_only else "Gateway"
    rows = [row for row in report["endpoints"] if row["kind"] == kind]
    assert rows, out
    for row in rows:
        if row["target"]:
            assert row["tls"] is True and row["negotiated_group"], row
        else:
            assert row["failures"] == [f"the {kind} has no address in its status"], row
    assert kind not in report["kinds_not_in_cluster"]


def test_each_recipe_states_what_the_spec_asks() -> None:
    for name in NAMES:
        recipe = tomllib.loads((RECIPES / name / "recipe.toml").read_text())
        for key in ("controller", "version", "tested", "api", "confidence", "setting", "mesh_mtls"):
            assert recipe.get(key), (name, key)
        assert recipe["confidence"] in ("tested", "untested"), name
        assert (RECIPES / name / "README.md").is_file(), name
        assert (RECIPES / name / "install.sh").is_file(), name
        # K8S-R11: Istio must say that the setting does not cover mesh-internal mTLS.
        if name == "istio":
            assert recipe["mesh_mtls"].startswith("No."), name
