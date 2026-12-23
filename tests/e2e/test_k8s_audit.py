"""Spec 04, Part 3: the cluster audit in a kind cluster (K8S-R6, K8S-R7).

The cluster has a known mix: one Service with a PQ listener (the sidecar chart), one with a
classical TLS server, one with a plain HTTP port, and one that is no LoadBalancer.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pqtk_harness import Harness, names
from pqtk_harness.harness import CERT_DIR, docker
from pqtk_harness.images import NGINX, ImageSpec
from pqtk_harness.k8s import Cluster
from pqtk_harness.versions import REPO_ROOT, pinned

AUDIT_IMAGE = f"{names.PREFIX}-audit:dev"
WEB = f"{names.PREFIX}-test-web:dev"
MIX = """
apiVersion: v1
kind: ConfigMap
metadata: {name: old-conf}
data:
  default.conf: |
    server { listen 80; location / { return 200 "plain\\n"; } }
    server {
      listen 443 ssl;
      ssl_certificate /certs/tls.crt;
      ssl_certificate_key /certs/tls.key;
      ssl_ecdh_curve X25519:prime256v1;
      location / { return 200 "old\\n"; }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: old}
spec:
  replicas: 1
  selector: {matchLabels: {app: old}}
  template:
    metadata: {labels: {app: old}}
    spec:
      containers:
        - name: web
          image: IMAGE
          imagePullPolicy: Never
          volumeMounts:
            - {name: conf, mountPath: /etc/nginx/conf.d}
            - {name: certs, mountPath: /certs}
      volumes:
        - {name: conf, configMap: {name: old-conf}}
        - {name: certs, secret: {secretName: site-tls}}
---
apiVersion: v1
kind: Service
metadata: {name: old}
spec:
  type: LoadBalancer
  selector: {app: old}
  ports: [{name: https, port: 443}, {name: http, port: 80}]
---
apiVersion: v1
kind: Service
metadata: {name: app}
spec:
  selector: {app: old}
  ports: [{port: 80}]
"""


@pytest.fixture(scope="module")
def cluster(
    harness: Harness, probe_image: str, build_image: Callable[[ImageSpec], str]
) -> Iterator[Cluster]:
    proxy = build_image(NGINX)
    docker("pull", "-q", pinned("NGINX_IMAGE"), timeout=600)
    docker("tag", pinned("NGINX_IMAGE"), WEB)
    docker(
        "build", "-q", "-f", str(REPO_ROOT / "images" / "audit" / "Dockerfile"),
        "--build-arg", f"PROBE={probe_image}", "-t", AUDIT_IMAGE, str(REPO_ROOT),
        timeout=1800,
    )  # fmt: skip
    harness.make_cert("k8saudit")
    with Cluster(volumes={harness.cert_volume: CERT_DIR}) as made:
        made.load(proxy, probe_image, WEB, AUDIT_IMAGE)
        made.tools(
            f"kubectl create secret tls site-tls --cert={CERT_DIR}/k8saudit.crt"
            f" --key={CERT_DIR}/k8saudit.key"
        )
        made.apply(MIX.replace("IMAGE", WEB))
        made.tools(
            "kubectl rollout status deployment/old --timeout=180s &&"
            " helm install front /charts/pqtk-sidecar"
            f" --set image.repository={names.image_name('nginx')}"
            " --set image.tag=dev --set image.pullPolicy=Never --set backend.address=app:80"
            " --set tls.secretName=site-tls --set service.type=LoadBalancer --wait --timeout 180s"
        )
        made.wait_service("front-pqtk:443")
        made.wait_service("old:443")
        yield made


def run_audit(cluster: Cluster, release: str, *sets: str) -> tuple[str, dict[str, Any], str]:
    """Install the audit chart, wait for the Job to end, return its log, report, and state."""
    flags = " ".join(f"--set {item}" for item in sets)
    job = f"{release}-pqtk-audit"
    out = cluster.tools(
        f"helm install {release} /charts/pqtk-audit --set image.repository={names.PREFIX}-audit"
        f" --set image.tag=dev --set image.pullPolicy=Never {flags} >/dev/null && "
        f" i=0; while [ $i -lt 180 ]; do"
        f" s=$(kubectl get job {job} -o jsonpath='{{.status.succeeded}}/{{.status.failed}}');"
        f' [ "$s" != / ] && break; i=$((i+1)); sleep 1; done;'
        f' kubectl logs job/{job}; echo "state=$s"'
    ).stdout
    log, _, state = out.rpartition("state=")
    report_line = next(line for line in reversed(log.splitlines()) if line.startswith("{"))
    return log, json.loads(report_line), state.strip()


def test_the_report_equals_the_known_mix(cluster: Cluster) -> None:
    """K8S-R6: each endpoint is in the report with its negotiated group and class."""
    log, report, state = run_audit(cluster, "audit")
    rows = {row["target"]: row for row in report["endpoints"]}
    assert set(rows) == {"front-pqtk.default.svc:443", "old.default.svc:443", "old.default.svc:80"}
    front, old, plain = (rows[key] for key in sorted(rows))
    assert (front["negotiated_group"], front["group_class"], front["pass"]) == (
        "X25519MLKEM768", "hybrid", True,
    )  # fmt: skip
    assert (old["negotiated_group"], old["group_class"], old["pass"]) == (
        "X25519",
        "classical",
        False,
    )
    assert old["tls"] is True and old["failures"]
    assert plain["tls"] is False and plain["pass"] is False and plain["negotiated_group"] is None
    assert (report["passed"], report["not_passed"]) == (1, 2)
    assert report["kinds_not_in_cluster"] == ["Gateway"]
    # The table has the same facts, and the Job fails: one endpoint is not PQ.
    assert "1 passed, 2 not passed (profile pq-required)" in log
    assert "NO TLS:" in log and "FAIL:" in log and "The cluster has no Gateway kind." in log
    assert state == "/1"


def test_the_audit_has_read_rights_on_three_kinds_only(cluster: Cluster) -> None:
    """K8S-R7. The API server answers what the service account can do."""
    role = json.loads(cluster.tools("kubectl get clusterrole audit-pqtk-audit -o json").stdout)
    assert [(rule["apiGroups"], rule["resources"], rule["verbs"]) for rule in role["rules"]] == [
        ([""], ["services"], ["get", "list"]),
        (["networking.k8s.io"], ["ingresses"], ["get", "list"]),
        (["gateway.networking.k8s.io"], ["gateways"], ["get", "list"]),
    ]
    account = "--as=system:serviceaccount:default:audit-pqtk-audit"
    questions = (
        "list services", "list ingresses.networking.k8s.io", "get secrets", "list secrets",
        "list pods", "create services", "delete services", "patch ingresses.networking.k8s.io",
    )  # fmt: skip
    script = "; ".join(
        f"echo {question}: $(kubectl auth can-i {question} -A {account} 2>/dev/null)"
        for question in questions
    )
    answers = cluster.tools(script, check=False).stdout.splitlines()
    assert answers == [
        "list services: yes", "list ingresses.networking.k8s.io: yes", "get secrets: no",
        "list secrets: no", "list pods: no", "create services: no", "delete services: no",
        "patch ingresses.networking.k8s.io: no",
    ]  # fmt: skip


def test_the_profile_of_the_audit_is_a_setting(cluster: Cluster) -> None:
    """Under `compat` the PQ listener passes also. The old server has X25519 and P-256
    only, and `compat` permits neither by default: it still fails."""
    _, report, state = run_audit(cluster, "auditcompat", "profile=compat")
    assert report["profile"] == "compat"
    rows = {row["target"]: row for row in report["endpoints"]}
    assert rows["front-pqtk.default.svc:443"]["pass"] is True
    assert rows["old.default.svc:443"]["pass"] is False
    assert state == "/1"


def test_an_audit_with_no_access_to_the_api_gives_no_report(cluster: Cluster) -> None:
    """Fail closed: with no list of the endpoints, the audit prints no result and fails.
    This pod has no service account token."""
    code, out = cluster.run_pod(AUDIT_IMAGE)
    assert code == 2 and "passed" not in out
