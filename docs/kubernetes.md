# Kubernetes

A Kubernetes team ends TLS in an ingress controller, a Gateway API implementation, or a service mesh.
Each one has a different PQ setting, and some have none.

The toolkit gives four things for a cluster: tested controller recipes, a sidecar chart, a cluster audit, and example policies.

```mermaid
flowchart TD
    q{"Can your ingress or gateway<br/>negotiate a hybrid group?"}
    q -- "Yes, with a setting" --> r["Part 1: use the recipe<br/>for your controller"]
    q -- No --> s["Part 2: put the pqtk-sidecar chart<br/>in front of the workload"]
    q -- "Not sure" --> a["Part 3: run the cluster audit"]
    a --> q
    r --> p["Prove it: the cluster audit"]
    s --> p
```

## Part 1: Controller recipes

One directory per controller, with tested values or manifests:

`traefik/`, `envoy-gateway/`, `istio/`, `cilium/`, `kgateway/`, `nginx-gateway-fabric/`, `haproxy-ingress/`, `contour/`.

Each recipe states the minimum controller version, the setting, the command that verifies the result, and the confidence level.
A recipe with no passing test in CI has the mark "untested". Do not treat it as proof.

Two facts that the project tested on the proxies themselves:

- **Envoy has no hybrid group with no setting.** An Envoy-based controller needs an explicit group list.
- **Envoy and Traefik cannot refuse AES-128 in TLS 1.3.** See [Limits](limits.md#cipher-suites-in-tls-13).

<!-- TODO: add the path of the recipes directory and a table of the tested controller versions when the recipes exist. -->
<!-- TODO: the Istio setting (`meshConfig.tlsDefaults.ecdhCurves`, for gateways only) comes from a secondary source. Confirm it before this page names it as tested. -->

## Part 2: The sidecar chart

`pqtk-sidecar` is a Helm chart for a workload whose ingress cannot negotiate a hybrid group. It has two modes:

| Mode | What it does |
|---|---|
| Injected sidecar | Adds a [proxy image](proxy-images.md) container to a pod. It ends TLS and sends the traffic to `127.0.0.1`. |
| Standalone deployment | Runs the proxy image as a `Deployment` and a `Service` in front of a `Service` that you already have. |

The chart values map to the `PQTK_*` variables of the images. The certificate comes from a `Secret`, which cert-manager can manage.

<!-- TODO: add the install command and the values table when the chart is final. -->

Security defaults of the chart:

- The sidecar mounts no service account token unless a feature needs it.
- Private keys come from `Secret` mounts only.
- The chart has example network policies, so that only the sidecar can reach the backend.

## Part 3: The cluster audit

The audit is a `Job`, with a CLI wrapper. It does three things:

1. It lists the `Ingress` objects, the `Gateway` objects, and the `Service` objects of type `LoadBalancer` that have TLS ports.
2. It runs `pqtk-probe check` against each endpoint from inside the cluster.
3. It writes a report as JSON and as a table.

The audit needs read-only access to those resource kinds, and nothing more.

## Part 4: Example policies

Example admission policies, for Kyverno and for `ValidatingAdmissionPolicy`, reject a `Gateway` with a TLS listener below TLS 1.3.

**A policy cannot see the negotiated group.** It reads a manifest, not a handshake. So the audit stays necessary.

## Limits

- The toolkit ships no ingress controller and forks none.
- Mesh-internal mTLS is covered only where the mesh has a setting for it.
- A cloud load balancer in front of the cluster is a different endpoint. Run the probe from outside the cluster also.
- The sidecar protects the hop to the pod. Traffic between the sidecar and the application stays inside the pod.
