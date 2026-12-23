# Plan: spec 04 — Kubernetes delivery

Date: 2026-12-06. Status: in work. The user decided the four questions of section 4 on 2026-12-06.
Order: sixth in `specs/README.md`, after spec 03. Spec 08 Part 4 (PQ certificates in a cluster) follows it.
Method: spec first, test first, and a fact from a real handshake only.

## 1. What this plan gives

A Kubernetes team gets a tested way to a hybrid key exchange at the edge of a cluster, and a report that says which TLS listeners of the cluster have it.

## 2. What is known now

| Fact | Level |
|---|---|
| `kind` v0.33.0 (2026-08-26) makes a cluster on this machine from a tool container with the Docker socket. Its node image is Kubernetes v1.37.0. Helm is at v4.3.2, and Kubernetes at v1.37.3. | T (the cluster started); P (the release pages) |
| The project has no `kind`, `helm`, or `kubectl` on the machine. A tool image with pinned binaries is needed, as for Ansible. | T |
| Envoy has no hybrid group with no setting; the `pqtk-envoy` image sets one. An Envoy-based controller needs a way to set the group list. | T (spec 01) |
| Go has `X25519MLKEM768` by default from 1.24, when `go.mod` says `go 1.24` or later. Traefik and other Go controllers depend on the Go version and the `go.mod` of each release. | T for Go (spec 05); not verified for a controller |
| Each row of "Existing work" in spec 04 (Istio settings, Envoy Gateway, Traefik, the cloud load balancers) | Not verified |

## 3. What the facts change in spec 04

1. **Validation names `kind` jobs per controller and version.** Each controller is a new install with its own images. The CI run is over one hour already; controller tests must go into the weekly job, with a small guard in each push.
2. **"Injected sidecar" has no form in the spec.** A chart cannot add a container to a pod of another chart. The ways are: a snippet that the user puts into their own pod template, or an admission webhook. Decision 2.
3. **K8S-R12 (Terraform on EKS, GKE, AKS) cannot be tested** with no cloud account. Decision 3.

## 4. Decisions for the user

1. **The controllers of the first build.** Spec 04 lists eight. Proposed: the sidecar chart and the audit first, then four recipes: Envoy Gateway, Traefik, Istio (gateway), and NGINX Gateway Fabric. The other four (Cilium, kgateway, HAProxy Ingress, Contour) follow.
2. **The sidecar mode.** Proposed: the chart has the standalone mode (a `Deployment` and a `Service` in front of an existing `Service`), and the docs have a tested container snippet for a pod of the user. No admission webhook.
3. **The Terraform examples for EKS, GKE, and AKS.** Proposed: not in this build. The project has no cloud account to test them, and an example that no test covers is against the rules of the project.
4. **From spec 03:** should the proxy images permit a classical backend hop to an address of the host itself? Today method A of the front end role cannot use an old server that has TLS only.

**Answers (2026-12-06):**
1. **All eight recipes.**
2. The standalone chart, and a tested snippet for a pod of the user. No admission webhook.
3. The user said: "aws cli should be authenticated". So the EKS example can get a real test. On 2026-12-06 the AWS CLI of this machine had no credentials; the user must log in first. A test on EKS makes paid resources: ask the user before each create. GKE and AKS have no account: their examples stay open.
4. **Yes: a classical backend hop for a loopback address only.** A change of spec 01; then method A of spec 03 can use an old server that has TLS only.

## 5. Tasks (after the decisions)

| Task | Covers | Test that proves it |
|---|---|---|
| K1 Spec changes: the facts, the decisions, new IDs. | All | Spec review. |
| K2 The tool image (`kind`, `kubectl`, `helm`, pinned by checksum) and a harness helper that makes a cluster and loads the project images into it. | Validation | e2e: a cluster starts; a pod runs `pqtk-probe`. |
| K3 The chart `pqtk-sidecar`, standalone mode: `Deployment`, `Service`, the `PQTK_*` values, a `Secret` for the certificate, the security context, the resource requests. | K8S-R2 to K8S-R5 | `helm lint`; e2e in `kind` under each profile: a probe pod sees the group; a classical client fails under `pq-required`. |
| K4 cert-manager `Certificate` and the `ServiceMonitor` option. | K8S-R5, K8S-R8 | e2e with cert-manager in `kind`; the rendered `ServiceMonitor`. |
| K5 The audit: a `Job` that lists the TLS endpoints and runs `pqtk-probe check`; the report; the `ClusterRole`. | K8S-R6, K8S-R7 | e2e: a cluster with a PQ listener and a classical one; the report equals the truth; the role has `get` and `list` only. |
| K6 The controller recipes of decision 1, each with its fact check first. | K8S-R1, K8S-R9, K8S-R11 | e2e per controller in `kind`: the negotiated group at the gateway. |
| K7 The example policies, and the network policy example. | Part 4, security requirements | e2e: a `ValidatingAdmissionPolicy` refuses a `Gateway` below TLS 1.3. |
| K8 Docs: the guide, the migration note for ingress-nginx users, the limits. `crypto-change-review`. | K8S-R10 | The unit tests of the docs. |

**Gate after K5 and after K8: report to the user.**

## 5.1 Progress

| Task | State |
|---|---|
| K1 | Done for Parts 2 and 3. K8S-R2 changed; K8S-R13, K8S-R14 new. |
| K2 | Done. `tools/k8s-tools` (kind v0.33.0, kubectl v1.37.3, Helm v4.3.2, each by checksum), `python/pqtk_harness/k8s.py`. |
| K3 | Done. `charts/pqtk-sidecar`, `tests/e2e/test_k8s_chart.py` (7 tests, about 2 minutes). |
| K4 | Templates exist (`Certificate`, `ServiceMonitor`, `NetworkPolicy`); no cluster test yet. |
| K5 | Done. `python/pqtk_audit`, `images/audit`, `charts/pqtk-audit`, `tests/e2e/test_k8s_audit.py` (4 tests), `tests/unit/test_audit_discover.py`. |
| K4 | Done. cert-manager 1.21.3 and the metrics port in the cluster; the `ServiceMonitor` as rendered text. The sidecar snippet `k8s/examples/sidecar-pod.yaml` has a test. |
| K6 | Done: eight directories in `k8s/recipes/`, `tests/e2e/test_k8s_recipes.py`. Six recipes; Contour and Cilium have no setting (UG-23, UG-24); Traefik has none for a Gateway (UG-22). |
| K7 | Done for the admission policy (`tests/e2e/test_k8s_policy.py`). The Kyverno form and the `NetworkPolicy` option have no cluster test. |
| K8 | The guide is written. Open: `crypto-change-review`, and the Terraform example for EKS (it waits for AWS credentials). |
| F8 (decision 4) | Done. IMG-R45, `PQTK_BACKEND_TLS=local`. |

Facts found in the build (T, 2026-12-06):
- `kind load docker-image` fails for an image that the Docker host pulled for one platform ("content digest not found"). The helper imports the image into the node with `ctr`.
- `kubectl run -i` loses the output of a pod that ends fast. The helper waits for the end and reads the log.
- A Service address refuses connections for a moment after its pod is ready.
- `pqtk-probe` cannot offer `SecP384r1MLKEM1024`; under `cnsa` it negotiates `MLKEM1024`. A `curl` with OpenSSL 3.5 connects under `cnsa` only with `--curves SecP384r1MLKEM1024`.
- Envoy offers no P-384 to a backend by default: a `local` backend with P-384 only does not fit `pqtk-envoy`.

## 6. Risks

- **Run time and images.** Each controller pulls large images into the `kind` node. The tests need a place outside the push pipeline.
- **A `kind` cluster is not a cloud cluster.** No cloud load balancer is in the path; open questions 3 and 5 of spec 04 stay open.
- **Versions move fast.** A recipe is true for the tested controller version only. Each recipe states it.
