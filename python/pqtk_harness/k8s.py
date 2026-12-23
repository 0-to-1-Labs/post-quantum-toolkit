"""A kind cluster for the Kubernetes tests (specs/04).

Each command runs in the tool image (`tools/k8s-tools`): kind, kubectl, and Helm with
pinned checksums. kind makes its node as a container on the Docker host, so the tool
container gets the Docker socket. kubectl and Helm reach the API server over the Docker
network `kind`, with the internal kubeconfig.
"""

from __future__ import annotations

import json
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Self

from pqtk_harness import names
from pqtk_harness.harness import DockerError, docker
from pqtk_harness.versions import REPO_ROOT, pinned

TOOLS_IMAGE = f"{names.PREFIX}-k8s-tools:dev"
SOCKET = "/var/run/docker.sock"


def build_tools() -> str:
    context = REPO_ROOT / "tools" / "k8s-tools"
    docker("build", "-q", "-f", str(context / "Dockerfile"), "-t", TOOLS_IMAGE, str(context),
           timeout=1800)  # fmt: skip
    return TOOLS_IMAGE


@dataclass
class Cluster:
    """One kind cluster with one node. Use it as a context manager."""

    name: str = field(default_factory=lambda: f"{names.PREFIX}t-{uuid.uuid4().hex[:8]}")
    volumes: dict[str, str] = field(default_factory=dict)
    """More Docker volumes for the tool container: volume name -> path."""
    config: str = ""
    """A kind cluster config (YAML), for a cluster that differs from the default."""

    @property
    def kube_volume(self) -> str:
        return f"{self.name}-kube"

    def __enter__(self) -> Self:
        build_tools()
        docker("volume", "create", self.kube_volume)
        try:
            # With a config that has no default network, the node is not ready before the
            # test installs a network: no wait then.
            extra = ["--config", "-"] if self.config else ["--wait", "240s"]
            docker(
                "run", "--rm", "-i", "-v", f"{SOCKET}:{SOCKET}", TOOLS_IMAGE,
                "kind", "create", "cluster", "--name", self.name,
                "--image", pinned("KIND_NODE_IMAGE"), *extra,
                timeout=900, stdin=self.config,
            )  # fmt: skip
            docker(
                "run", "--rm", "-v", f"{SOCKET}:{SOCKET}", "-v", f"{self.kube_volume}:/kube",
                TOOLS_IMAGE, "sh", "-c",
                f"kind get kubeconfig --internal --name {self.name} > /kube/config",
            )  # fmt: skip
        except DockerError:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *_: object) -> None:
        docker(
            "run", "--rm", "-v", f"{SOCKET}:{SOCKET}", TOOLS_IMAGE,
            "kind", "delete", "cluster", "--name", self.name,
            check=False, timeout=300,
        )  # fmt: skip
        docker("volume", "rm", self.kube_volume, check=False)

    def load(self, *images: str) -> None:
        """Copy images of the Docker host into the node, so a pod can use them with no pull.

        Not `kind load docker-image`: it imports each platform of an image, and the Docker
        host has the layers of one platform only for an image that it pulled (tested
        2026-12-06: "content digest ... not found"). So the node imports its own platform.
        """
        node = f"{self.name}-control-plane"
        for image in images:
            docker(
                "run", "--rm", "-v", f"{SOCKET}:{SOCKET}", TOOLS_IMAGE, "sh", "-c",
                f"docker save '{image}' | docker exec -i {node}"
                " ctr --namespace=k8s.io images import --digests --snapshotter=overlayfs -",
                timeout=900,
            )  # fmt: skip

    def tools(
        self, script: str, *, check: bool = True, timeout: float = 600, stdin: str = ""
    ) -> subprocess.CompletedProcess[str]:
        """Run a shell script with kubectl and Helm. The charts of the repository are at
        `/charts`, and the manifests of `k8s/` at `/k8s`, read only."""
        mounts = [part for name, path in self.volumes.items() for part in ("-v", f"{name}:{path}")]
        return docker(
            "run", "--rm", "-i", "--network", "kind", "-v", f"{self.kube_volume}:/kube", *mounts,
            "-v", f"{REPO_ROOT / 'charts'}:/charts:ro", "-v", f"{REPO_ROOT / 'k8s'}:/k8s:ro",
            TOOLS_IMAGE, "sh", "-c", script,
            check=check, timeout=timeout, stdin=stdin,
        )  # fmt: skip

    def apply(self, manifest: str, namespace: str = "default") -> None:
        self.tools(f"kubectl apply -n {namespace} -f -", stdin=manifest)

    def run_pod(
        self, image: str, *args: str, namespace: str = "default", timeout: int = 120
    ) -> tuple[int, str]:
        """Run one command in a new pod. Return its exit code and its output.

        The pod runs to its end, and then the output comes from its log: `kubectl run -i`
        loses the output of a pod that ends fast (seen 2026-12-06). The image must be in
        the node (`load`). The pod has no service account token.
        """
        pod = f"run-{uuid.uuid4().hex[:8]}"
        overrides = json.dumps({"spec": {"automountServiceAccountToken": False}})
        phase = "{.status.phase}"
        code = "{.status.containerStatuses[0].state.terminated.exitCode}"
        script = f"""
kubectl run {pod} -n {namespace} --restart=Never --image={image} --image-pull-policy=Never \\
    --overrides='{overrides}' -- {" ".join(args)} >/dev/null || exit 97
i=0
while [ $i -lt {timeout} ]; do
    state=$(kubectl get pod {pod} -n {namespace} -o jsonpath='{phase}')
    case $state in Succeeded | Failed) break ;; esac
    i=$((i + 1)); sleep 1
done
kubectl logs {pod} -n {namespace}
echo "exit=$(kubectl get pod {pod} -n {namespace} -o jsonpath='{code}')"
kubectl delete pod {pod} -n {namespace} --wait=false >/dev/null
"""
        out, _, exit_code = self.tools(script, timeout=timeout + 60).stdout.rpartition("exit=")
        return int(exit_code.strip() or 98), out

    def probe(self, *args: str, namespace: str = "default") -> tuple[int, dict[str, Any]]:
        """Run `pqtk-probe` in a pod of the cluster. Return its exit code and its JSON result."""
        code, out = self.run_pod(names.PROBE_IMAGE, *args, "--json", namespace=namespace)
        start = out.find("{")
        result: dict[str, Any] = json.JSONDecoder().raw_decode(out[start:])[0] if start >= 0 else {}
        return code, result

    def wait_service(self, target: str, namespace: str = "default", timeout: float = 60) -> None:
        """Wait until a TCP connection to a Service gets an answer.

        A Service address refuses connections for a moment after its pod is ready: the node
        has not set the endpoint up yet (seen 2026-12-06 with kind v0.33.0).
        """
        deadline = time.monotonic() + timeout
        while True:
            _, result = self.probe("tls", target, namespace=namespace)
            if "TCP connection" not in str(result.get("error")):
                return
            if time.monotonic() > deadline:
                raise TimeoutError(f"{target}: {result.get('error')}")
            time.sleep(1)
