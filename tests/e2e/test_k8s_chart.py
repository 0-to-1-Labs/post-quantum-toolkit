"""Spec 04, Part 2: the chart `pqtk-sidecar` in a kind cluster (K8S-R2 to K8S-R5).

A probe pod in the cluster makes each handshake. The cluster has one node; the images of
the project are loaded into it, so no pod pulls a project image.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Harness, names
from pqtk_harness.harness import CERT_DIR, docker
from pqtk_harness.images import NGINX, ImageSpec
from pqtk_harness.k8s import Cluster
from pqtk_harness.versions import REPO_ROOT, pinned

# The group that the probe negotiates. Under cnsa the probe cannot offer the hybrid group
# SecP384r1MLKEM1024 (its TLS library has none), so it gets MLKEM1024 of the same profile.
GROUP = {"pq-required": "X25519MLKEM768", "compat": "X25519MLKEM768", "cnsa": "MLKEM1024"}
WEB = f"{names.PREFIX}-test-web:dev"
# cert-manager v1.21.3: the install manifest of the release, by its SHA-256 (2026-12-06).
# The manifest names its three images by tag; the kind node pulls them.
CERT_MANAGER_MANIFEST = (
    "https://github.com/cert-manager/cert-manager/releases/download/v1.21.3/cert-manager.yaml"
)
CERT_MANAGER_SHA256 = "c04a51295adda2b1a775146751f973e787190778c7f35180861d9678876e5c74"
BACKEND = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  replicas: 1
  selector: {matchLabels: {app: app}}
  template:
    metadata: {labels: {app: app}}
    spec:
      containers:
        - name: web
          image: IMAGE
          imagePullPolicy: Never
---
apiVersion: v1
kind: Service
metadata: {name: app}
spec:
  selector: {app: app}
  ports: [{port: 80}]
"""


@pytest.fixture(scope="module")
def cluster(
    harness: Harness, probe_image: str, build_image: Callable[[ImageSpec], str]
) -> Iterator[Cluster]:
    proxy = build_image(NGINX)
    # A local name: a pod cannot name an image of the node by tag and digest together.
    web = WEB
    docker("pull", "-q", pinned("NGINX_IMAGE"), timeout=600)
    docker("tag", pinned("NGINX_IMAGE"), web)
    harness.make_cert("k8s")
    with Cluster(volumes={harness.cert_volume: CERT_DIR}) as made:
        made.load(proxy, probe_image, web)
        made.apply(BACKEND.replace("IMAGE", web))
        made.tools(
            f"kubectl create secret tls site-tls --cert={CERT_DIR}/k8s.crt --key={CERT_DIR}/k8s.key"
            " && kubectl rollout status deployment/app --timeout=180s"
        )
        yield made


def install(cluster: Cluster, release: str, *sets: str, check: bool = True) -> str:
    flags = " ".join(f"--set {item}" for item in (
        f"image.repository={names.image_name('nginx')}", "image.tag=dev", "image.pullPolicy=Never",
        "backend.address=app:80", "tls.secretName=site-tls", *sets,
    ))  # fmt: skip
    return cluster.tools(
        f"helm upgrade --install {release} /charts/pqtk-sidecar {flags} --wait --timeout 180s 2>&1",
        check=check,
    ).stdout


def test_helm_lint_passes(cluster: Cluster) -> None:
    """K8S-R3."""
    out = cluster.tools(
        "helm lint /charts/pqtk-sidecar --strict --set image.tag=dev"
        " --set backend.address=app:80 --set tls.secretName=site-tls 2>&1"
    ).stdout
    assert "1 chart(s) linted, 0 chart(s) failed" in out


@pytest.mark.parametrize("profile", ["pq-required", "compat", "cnsa"])
def test_the_chart_gives_the_group_of_each_profile(cluster: Cluster, profile: str) -> None:
    """K8S-R2, K8S-R3: the standalone mode. A probe pod checks the Service against the profile."""
    release = f"front-{profile.replace('-', '')}"
    install(cluster, release, f"profile={profile}")
    cluster.wait_service(f"{release}-pqtk:443")
    code, result = cluster.probe("check", "--profile", profile, f"{release}-pqtk:443")
    assert code == 0, json.dumps(result)[:3000]
    groups = {shake["negotiated_group"] for shake in result["handshakes"] if shake["ok"]}
    assert GROUP[profile] in groups, groups
    # A request reaches the backend Service through the proxy.
    # Under cnsa a client with default groups cannot connect: curl must offer the cnsa group.
    curves = ["--curves", "SecP384r1MLKEM1024"] if profile == "cnsa" else []
    url = f"https://{release}-pqtk/"
    _, page = cluster.run_pod(
        WEB, "curl", "-sk", *curves, "-o", "/dev/null", "-w", "%{http_code}", url
    )
    assert page.strip().endswith("200"), page


def test_the_pod_has_no_rights_that_it_does_not_need(cluster: Cluster) -> None:
    """K8S-R4, and the security requirements of the spec."""
    install(cluster, "front-pqrequired")
    pods = json.loads(cluster.tools(
        "kubectl get pods -l app.kubernetes.io/instance=front-pqrequired -o json"
    ).stdout)  # fmt: skip
    (pod,) = pods["items"]
    spec = pod["spec"]
    (container,) = spec["containers"]
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    context = container["securityContext"]
    assert context["readOnlyRootFilesystem"] is True
    assert context["allowPrivilegeEscalation"] is False
    assert context["capabilities"] == {"drop": ["ALL"]}
    assert container["resources"]["requests"] == {"cpu": "50m", "memory": "64Mi"}
    # The key comes from the Secret mount only, and no token of a service account is there.
    mounts = {mount["mountPath"] for mount in container["volumeMounts"]}
    assert mounts == {"/certs", "/tmp"}  # noqa: S108 - a path in the container
    listing = cluster.tools(
        f"kubectl exec {pod['metadata']['name']} -- sh -c"
        " 'id -u; ls /var/run/secrets/kubernetes.io 2>&1 | head -1; touch /etc/x 2>&1 | head -1'"
    ).stdout
    assert listing.splitlines()[0] == "101"
    assert "No such file" in listing and "Read-only file system" in listing


def test_a_chart_with_a_missing_or_bad_value_does_not_install(cluster: Cluster) -> None:
    for sets, reason in (
        (("profile=strict",), "profile must be pq-required, compat, or cnsa."),
        (("listenPort=443",), "listenPort must be above 1024"),
        (("backend.tls=verify",), "backend.tls=verify needs backend.caSecret"),
        (("backend.address=",), "Set backend.address"),
        (("tls.secretName=",), "Set tls.secretName"),
    ):
        out = install(cluster, "bad", *sets, check=False)
        assert reason in out, out
    assert "bad" not in cluster.tools("helm list -q").stdout.split()


def test_a_self_test_that_fails_keeps_the_pod_out_of_the_service(cluster: Cluster) -> None:
    """Fail closed: a certificate Secret with a key that does not fit stops the container,
    so the Deployment never gets ready and Helm reports the failure."""
    cluster.tools(
        f"kubectl create secret generic bad-tls --from-file=tls.crt={CERT_DIR}/k8s.crt"
        f" --from-file=tls.key={CERT_DIR}/k8s.crt"
    )
    out = cluster.tools(
        f"helm upgrade --install broken /charts/pqtk-sidecar --set image.repository="
        f"{names.image_name('nginx')} --set image.tag=dev --set image.pullPolicy=Never"
        " --set backend.address=app:80 --set tls.secretName=bad-tls --wait --timeout 40s 2>&1",
        check=False,
    ).stdout
    assert "Error" in out or "timed out" in out or "context deadline" in out, out
    ready = cluster.tools(
        "kubectl get deployment broken-pqtk -o jsonpath='{.status.readyReplicas}'"
    ).stdout.strip()
    assert ready in ("", "0")
    cluster.tools("helm uninstall broken")


def test_cert_manager_makes_the_certificate_of_the_listener(cluster: Cluster) -> None:
    """K8S-R5: with `tls.certManager.enabled`, the chart makes a `Certificate`, cert-manager
    makes the Secret, and the listener answers with that certificate."""
    url, digest = CERT_MANAGER_MANIFEST, CERT_MANAGER_SHA256
    cluster.tools(
        f"curl -fsSL -o /tmp/cm.yaml {url} && echo '{digest}  /tmp/cm.yaml' | sha256sum -c -"
        " && kubectl apply -f /tmp/cm.yaml >/dev/null"
        " && kubectl -n cert-manager rollout status deployment/cert-manager-webhook --timeout=300s"
        " && kubectl -n cert-manager rollout status deployment/cert-manager --timeout=300s",
        timeout=900,
    )
    issuer = "apiVersion: cert-manager.io/v1\nkind: ClusterIssuer\nmetadata: {name: test-ca}\n"
    # The webhook of cert-manager needs a moment after its rollout.
    cluster.tools(
        "i=0; until kubectl apply -f - >/dev/null 2>&1 <<EOF\n"
        f"{issuer}spec: {{selfSigned: {{}}}}\nEOF\n"
        "do i=$((i+1)); [ $i -gt 60 ] && exit 1; sleep 2; done"
    )
    install(
        cluster, "cm", "tls.secretName=", "tls.certManager.enabled=true",
        "tls.certManager.issuerRef.name=test-ca", "tls.certManager.issuerRef.kind=ClusterIssuer",
        "tls.certManager.dnsNames={cm-pqtk,cm-pqtk.default.svc}",
    )  # fmt: skip
    cluster.wait_service("cm-pqtk:443")
    secret = json.loads(cluster.tools("kubectl get secret cm-pqtk-tls -o json").stdout)
    assert secret["type"] == "kubernetes.io/tls"
    assert secret["metadata"]["annotations"]["cert-manager.io/issuer-name"] == "test-ca"
    code, result = cluster.probe("check", "--profile", "pq-required", "cm-pqtk:443")
    assert code == 0, json.dumps(result)[:2000]
    shake = result["handshakes"][0]
    assert shake["negotiated_group"] == "X25519MLKEM768"
    assert shake["cert_key_algorithm"] in ("ECDSA P-384", "ecdsa-p384", "EC P-384"), shake


def test_the_metrics_option_opens_the_metrics_port_and_renders_a_service_monitor(
    cluster: Cluster,
) -> None:
    """K8S-R8. The cluster has no Prometheus operator: the ServiceMonitor is checked as text."""
    install(cluster, "met", "metrics.enabled=true")
    cluster.wait_service("met-pqtk:443")
    _, page = cluster.run_pod(WEB, "curl", "-s", "http://met-pqtk:9145/metrics")
    assert f"{names.PREFIX}_" in page and "# TYPE" in page, page[:300]
    rendered = cluster.tools(
        "helm template met /charts/pqtk-sidecar --set image.tag=dev --set backend.address=app:80"
        " --set tls.secretName=site-tls --set metrics.enabled=true"
        " --set metrics.serviceMonitor.enabled=true"
        " --set metrics.serviceMonitor.labels.release=prom"
    ).stdout
    monitor = rendered[rendered.index("kind: ServiceMonitor") :]
    assert "- port: metrics" in monitor and "release: prom" in monitor
    assert "app.kubernetes.io/instance: met" in monitor
    # With metrics off, the chart has no ServiceMonitor and no metrics port.
    plain = cluster.tools(
        "helm template met /charts/pqtk-sidecar --set image.tag=dev --set backend.address=app:80"
        " --set tls.secretName=site-tls --set metrics.serviceMonitor.enabled=true"
    ).stdout
    assert "ServiceMonitor" not in plain and "9145" not in plain


def test_the_sidecar_snippet_of_the_docs_works_in_a_pod(cluster: Cluster) -> None:
    """K8S-R2: the example manifest, with the test images in place of the two placeholders.
    The application listens on 127.0.0.1 only, so the proxy is the one way into the pod."""
    text = (REPO_ROOT / "k8s" / "examples" / "sidecar-pod.yaml").read_text()
    zeros = "@sha256:" + "0" * 64
    assert text.count(zeros) == 2
    conf = "server { listen 127.0.0.1:8080; location / { return 200 app; } }"
    shell = f"printf '{conf}' > /etc/nginx/conf.d/default.conf && exec nginx -g 'daemon off;'"
    app = (
        f"image: {WEB}\n          imagePullPolicy: Never\n"
        f"          command: [sh, -c]\n          args: [{json.dumps(shell)}]"
    )
    text = text.replace(f"image: registry.example/shop{zeros}", app)
    proxy = f"image: {names.image_name('nginx')}:dev\n          imagePullPolicy: Never"
    text = text.replace(f"image: registry.example/pqtk-nginx{zeros}", proxy)
    cluster.tools(
        f"kubectl create secret tls shop-tls --cert={CERT_DIR}/k8s.crt --key={CERT_DIR}/k8s.key"
    )
    cluster.apply(text)
    cluster.tools("kubectl rollout status deployment/shop --timeout=180s")
    cluster.wait_service("shop:443")
    code, result = cluster.probe("check", "--profile", "pq-required", "shop:443")
    assert code == 0, json.dumps(result)[:2000]
    _, page = cluster.run_pod(WEB, "curl", "-sk", "https://shop/")
    assert page.strip() == "app"
    # The application port has no listener on the pod address: only the proxy answers.
    ip = cluster.tools(
        "kubectl get pod -l app=shop -o jsonpath='{.items[0].status.podIP}'"
    ).stdout.strip()
    _, direct = cluster.run_pod(
        WEB, "curl", "-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", f"http://{ip}:8080/"
    )
    assert direct.strip() == "000"
