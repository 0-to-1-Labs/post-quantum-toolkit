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

- Istio: `meshConfig.tlsDefaults.ecdhCurves` for gateways; `COMPLIANCE_POLICY=pqc` on pilot (per Red Hat docs).
- Envoy Gateway, kgateway, Cilium: Envoy-based; PQ depends on the Envoy version and exposed settings.
- Traefik: Go-based; likely on by default. Not verified.
- Cloud load balancers: Google Cloud enables hybrid groups by default from October 2026 (secondary source). AWS and Azure status is not researched.

## Design

### Part 1: Controller recipes

A directory per controller with tested values or manifests:

`traefik/`, `envoy-gateway/`, `istio/`, `cilium/`, `kgateway/`, `nginx-gateway-fabric/`, `haproxy-ingress/`, `contour/`.

Each recipe states the minimum controller version, the setting, the verification command, and the confidence level.
A recipe with no passing test in CI is marked "untested".

### Part 2: Sidecar chart

A Helm chart, `pqtk-sidecar`, in two modes:

- **Injected sidecar:** adds the spec 01 container to a pod. It terminates TLS and forwards to `127.0.0.1`.
- **Standalone deployment:** runs the spec 01 image as a `Deployment` and `Service` in front of an existing `Service`.

Values map to the `PQTK_*` variables. Certificates come from a `Secret`, which cert-manager can manage.

### Part 3: Cluster audit

A `Job` (and a CLI wrapper) that:
1. Lists `Ingress`, `Gateway`, and `Service` objects of type `LoadBalancer` with TLS ports.
2. Runs `pqtk-probe check` against each endpoint from inside the cluster.
3. Writes a report as JSON and as a table.

The audit needs read-only access to the listed resource kinds.

### Part 4: Policy

Example admission policies (Kyverno and `ValidatingAdmissionPolicy`) that reject a `Gateway` with a TLS listener below 1.3.
These are examples. A policy cannot see the negotiated group, so the audit stays necessary.

## Requirements

- **K8S-R1** Each controller recipe has a CI test on `kind` that asserts the negotiated group at the ingress.
- **K8S-R2** The sidecar chart supports both modes.
- **K8S-R3** The sidecar chart passes `helm lint` and a `kind` install test under each profile.
- **K8S-R4** The chart sets resource requests, a read-only root filesystem, non-root user, and dropped capabilities.
- **K8S-R5** The chart supports cert-manager `Certificate` resources and plain `Secret` certificates.
- **K8S-R6** The audit lists every TLS endpoint it finds and its negotiated group and class.
- **K8S-R7** The audit runs with a `ClusterRole` limited to `get` and `list` on the needed kinds.
- **K8S-R8** The chart exposes the spec 01 metrics to Prometheus through a `ServiceMonitor` option.
- **K8S-R9** Recipes cover Gateway API first and Ingress second.
- **K8S-R10** The docs include a migration note for former ingress-nginx users.
- **K8S-R11** Each recipe states whether the setting covers mesh-internal mTLS. For Istio it does not.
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

1. Which controllers expose the TLS group list through Gateway API policy resources?
2. Does Traefik log or expose the negotiated group?
3. Does a cloud network load balancer in pass-through mode handle the larger ClientHello correctly?
4. Is an operator worth the cost, compared with a chart and a `Job`?
5. What is the PQ status of AWS ALB/NLB and Azure Application Gateway?

## Facts to verify

See `00-context.md` section 10, items 1, 3. Also verify every row in "Existing work" above.
