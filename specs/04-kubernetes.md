# 04 — Kubernetes delivery

Prefix: `K8S`. Language: Helm, YAML, Python (tests). Phase: 2. Depends on: specs 01, 02.

## Problem

Kubernetes teams terminate TLS in an ingress controller, a Gateway API implementation, or a service mesh.
Each has a different PQ setting, and some have none. ingress-nginx was retired in March 2026, so many teams are mid-migration.
Service-to-service traffic inside the cluster often uses mTLS with classical key exchange.

## Users

- A platform team that owns the cluster ingress.
- A startup with one cluster and default settings.

## Goals

- Tested PQ settings for the common ingress and gateway controllers.
- A sidecar chart for workloads whose ingress cannot do PQ.
- An audit that reports the PQ status of every TLS listener in a cluster.

## Non-goals

- A new ingress controller.
- A fork of any controller.
- Mesh-internal mTLS changes that the mesh does not support through configuration.

## Existing work

All rows T (tested in `kind` on 2026-12-06), unless a row says another level. The table with the settings is in `docs/kubernetes.md`.

- Istio 1.32.1: `meshConfig.tlsDefaults.ecdhCurves` works for a gateway. Mesh mTLS "does not respect ECDH curves" (P, the Istio API reference of release 1.32). `COMPLIANCE_POLICY=pqc`: not tested.
- Envoy Gateway v1.10.0: hybrid by default; `ClientTrafficPolicy` sets the groups. kgateway v2.5.2: classical only by default; listener `tls.options` sets the groups. Cilium v1.20.5: classical only, no setting (UG-24).
- Traefik v3.8.0: hybrid by default. A `TLSOption` works for an Ingress; a Gateway API listener has no TLS options (UG-22).
- NGINX Gateway Fabric v2.9.1 and HAProxy Ingress v0.16.4: hybrid by default; raw config snippets set the groups.
- Contour v1.33.8: classical only, no setting (UG-23).
- Cloud load balancers: Google Cloud enables hybrid groups by default from October 2026 (secondary source). AWS and Azure status is not researched.

## Design

### Part 1: Controller recipes

A directory per controller with tested values or manifests:

`traefik/`, `envoy-gateway/`, `istio/`, `cilium/`, `kgateway/`, `nginx-gateway-fabric/`, `haproxy-ingress/`, `contour/`.

Each recipe states the minimum controller version, the setting, the verification command, and the confidence level.
A recipe with no passing test in CI is marked "untested".

Built 2026-12-06 in `k8s/recipes/`: `recipe.toml` (the facts and the expected results), `install.sh`, the setting, and a README.
A controller with no setting has a recipe directory also, with `has_recipe = false`: the test proves that the listener still has no hybrid group, so a new upstream version shows itself.

### Part 2: Sidecar chart

A Helm chart, `pqtk-sidecar`, and a pod snippet (user decision, 2026-12-06):

- **Standalone deployment (the chart):** runs the spec 01 image as a `Deployment` and `Service` in front of an existing `Service`.
- **Sidecar container (a snippet in the docs):** the user adds the spec 01 container to their own pod template. It terminates TLS and forwards to `127.0.0.1`. A chart cannot add a container to a pod of another chart, and the project builds no admission webhook.

The chart refuses an install with a missing or wrong value (profile, backend, certificate Secret, a port below 1025, an image with no tag and no digest).
The pod has no service account token, a read-only root file system, no capability, and a user with no rights. The key comes from the `Secret` mount; `fsGroup` lets the proxy read it.

Values map to the `PQTK_*` variables. Certificates come from a `Secret`, which cert-manager can manage.

### Part 3: Cluster audit

A `Job` (and a CLI wrapper) that:
1. Lists `Ingress`, `Gateway`, and `Service` objects of type `LoadBalancer` with TLS ports.
2. Runs `pqtk-probe check` against each endpoint from inside the cluster.
3. Writes a report as JSON and as a table.

The audit needs read-only access to the listed resource kinds.

Built 2026-12-06: the package `python/pqtk_audit` (standard library only), the image `images/audit`, and the chart `charts/pqtk-audit`.
- A `Service` does not say which port has TLS. Each TCP port of a `LoadBalancer` Service is an endpoint, and the probe decides: a port with no TLS answer is in the report as "NO TLS".
- An `Ingress` endpoint is the address of its status with port 443 and each TLS host as the server name. A `Gateway` endpoint is the address of its status with the port of each HTTPS or TLS listener.
- An object with no address stays in the report as "NOT TESTED". The audit never leaves an endpoint out.
- The Job prints a table and then one line of JSON (schema 1). It fails unless each endpoint passes the profile.
- The test is from inside the cluster. A load balancer outside the cluster is not in the path.

### Part 4: Policy

Example admission policies (Kyverno and `ValidatingAdmissionPolicy`) that reject a `Gateway` with a TLS listener below 1.3.
These are examples. A policy cannot see the negotiated group, so the audit stays necessary.

Built 2026-12-06 in `k8s/policies/`: one rule for kgateway, as a `ValidatingAdmissionPolicy` (tested) and as a Kyverno policy (not tested). The Gateway API has no standard field for the TLS version or the groups, so a rule is for one controller.

## Requirements

- **K8S-R1** (Changed 2026-12-06.) Each controller recipe has a test on `kind` that asserts the negotiated group at the ingress, with no setting and with the recipe, and that a classical client fails with the recipe. The tests run in the weekly job (`PQTK_K8S_RECIPES=1`): each one installs a controller.
- **K8S-R2** (Changed 2026-12-06.) The chart has the standalone mode. The docs have a tested snippet for a sidecar container in a pod of the user.
- **K8S-R3** The sidecar chart passes `helm lint` and a `kind` install test under each profile.
- **K8S-R4** The chart sets resource requests, a read-only root filesystem, non-root user, and dropped capabilities.
- **K8S-R5** The chart supports cert-manager `Certificate` resources and plain `Secret` certificates.
- **K8S-R6** The audit lists every TLS endpoint it finds and its negotiated group and class.
- **K8S-R7** The audit runs with a `ClusterRole` limited to `get` and `list` on the needed kinds.
- **K8S-R8** The chart exposes the spec 01 metrics to Prometheus through a `ServiceMonitor` option.
- **K8S-R9** Recipes cover Gateway API first and Ingress second.
- **K8S-R10** The docs include a migration note for former ingress-nginx users.
- **K8S-R11** Each recipe states whether the setting covers mesh-internal mTLS. For Istio it does not.
- **K8S-R13** (New 2026-12-06.) The audit fails closed: with no complete list of the endpoints it prints no report and exits non-zero; an endpoint that it cannot test, or that fails the profile, makes the Job fail.
- **K8S-R14** (New 2026-12-06.) The chart refuses an install with a missing or wrong value, and a pod whose self-test fails never becomes ready.
- **K8S-R12** Terraform examples install the chart on EKS, GKE, and AKS, and note the cloud load balancer's own PQ status.

## Security requirements

- The sidecar never mounts a service account token unless a feature needs it.
- Private keys come from `Secret` mounts only.
- Network policy examples restrict the backend so that only the sidecar can reach it.

## Validation

- `kind` clusters in CI, one job per controller and version.
- A test client pod runs `pqtk-probe` in all three modes.
- The audit runs against a cluster with a known mix of PQ and classical listeners and must match the expected report.

## Upstream plan

- Where a controller hides the group setting, open an issue or send a patch to expose it.
- Offer PQ documentation to each controller project.

## Open questions

0. Decided by the user on 2026-12-06 (`plans/kubernetes.md`): all eight controller recipes; the standalone chart and a tested pod snippet, no admission webhook; the Terraform example for EKS gets a real test when the AWS CLI has credentials, and GKE and AKS stay open with no account.
1. Answered 2026-12-06: Envoy Gateway (`ClientTrafficPolicy`) and kgateway (listener `tls.options`). NGINX Gateway Fabric through a snippet. Istio through the mesh config. Traefik, Contour, and Cilium: not for a Gateway.
2. Does Traefik log or expose the negotiated group?
3. Does a cloud network load balancer in pass-through mode handle the larger ClientHello correctly?
4. Is an operator worth the cost, compared with a chart and a `Job`?
5. What is the PQ status of AWS ALB/NLB and Azure Application Gateway?

## Facts to verify

See `00-context.md` section 10, items 1, 3. Also verify every row in "Existing work" above.
