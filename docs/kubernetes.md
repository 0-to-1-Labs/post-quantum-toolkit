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

One directory per controller is in [`k8s/recipes/`](../k8s/recipes/). Each one has the install script that the test uses, the setting, and a README with the facts and the limits.

The project installed each controller in a `kind` cluster (Kubernetes 1.37) on 2026-12-06 and made real handshakes with `pqtk-probe`:

| Controller | Version | With no setting | A setting that refuses classical clients | Passes `pq-required` |
|---|---|---|---|---|
| [Envoy Gateway](../k8s/recipes/envoy-gateway/) | v1.10.0 | Hybrid, and classical also | `ClientTrafficPolicy`: `tls.ecdhCurves` | Yes, with the AES-128 exception |
| [Istio](../k8s/recipes/istio/) (gateway) | 1.32.1 | Hybrid, and classical also | `meshConfig.tlsDefaults.ecdhCurves` | Yes, with the AES-128 exception |
| [NGINX Gateway Fabric](../k8s/recipes/nginx-gateway-fabric/) | v2.9.1 | Hybrid, and classical also | A `SnippetsPolicy` with nginx directives | Yes |
| [HAProxy Ingress](../k8s/recipes/haproxy-ingress/) | v0.16.4 | Hybrid, and classical also | Three keys of the controller ConfigMap | Yes |
| [kgateway](../k8s/recipes/kgateway/) | v2.5.2 | **Classical only** | `tls.options` of the Gateway listener | Yes, with the AES-128 exception |
| [Traefik](../k8s/recipes/traefik/) | v3.8.0 | Hybrid, and classical also | Ingress: a `TLSOption`. **Gateway API: none.** | Ingress only, with the AES-128 exception |
| [Contour](../k8s/recipes/contour/) | v1.33.8 | **Classical only** | **None** | No |
| [Cilium](../k8s/recipes/cilium/) (Gateway API) | v1.20.5 | **Classical only** | **None** | No |

How to read the table:

- **"Hybrid, and classical also"** is the state of the profile `compat`, with one difference: these controllers accept standalone `X25519` or P-256, and `compat` does not by default. A client with a hybrid group is protected; an old client is not, and nothing tells you.
- **"Classical only"** means no PQ key exchange until you apply the recipe. For Contour and Cilium no recipe exists: use the sidecar chart of Part 2, or another controller for the public listeners.
- **The AES-128 exception:** Envoy and Go accept `TLS_AES_128_GCM_SHA256` in TLS 1.3, and no setting changes that. `pqtk-probe check` needs `--allow-aes128-tls13` there. See [Limits](limits.md#cipher-suites-in-tls-13).
- Each result is true for the tested version. The weekly test job runs each recipe again and fails when a result changes.

**Before you refuse classical clients,** read the [client compatibility matrix](client-compatibility.md). Each client with no hybrid group loses its connection.

**Mesh-internal mTLS is not covered.** A recipe is about the listener of a gateway or an ingress. For Istio, the API reference says that mesh mTLS "does not respect ECDH curves"; the project did not test the traffic between sidecars.

The three gaps that the project found are in `specs/upstream-gaps.md` (UG-22 Traefik, UG-23 Contour, UG-24 Cilium). None is reported upstream yet.

### If you move away from ingress-nginx

A move to a new controller is the moment to set the key exchange, because you test each host then in any case.

1. Before the move, run the cluster audit of Part 3. It gives you the group that each host negotiates today.
2. Choose the new controller with the table above. If you need to refuse classical clients on a Gateway, Traefik, Contour, and Cilium cannot do that today.
3. Apply the recipe on the new controller before you move the first host.
4. Run the audit again after each host. A host that the new controller serves with another group is in the report.

The project did not test ingress-nginx itself.

## Part 2: The sidecar chart

`pqtk-sidecar` is a Helm chart for a workload whose ingress cannot negotiate a hybrid group.
It runs a [proxy image](proxy-images.md) as a `Deployment` and a `Service` in front of a `Service` that you already have.

```mermaid
flowchart LR
    c["Client"] -->|"TLS, hybrid group"| s["Service &lt;release&gt;-pqtk<br/>port 443"]
    s --> p["PQTK proxy pod"]
    p -->|"HTTP"| b["Your Service"]
```

```
kubectl create secret tls site-tls --cert=site.crt --key=site.key

helm install front charts/pqtk-sidecar \
  --set image.repository=registry.example/pqtk-nginx --set image.digest=sha256:<64 hex> \
  --set backend.address=shop:80 --set tls.secretName=site-tls
```

| Value | Default | Meaning |
|---|---|---|
| `image.repository`, `image.digest` or `image.tag` | `pqtk-nginx`, none | The proxy image. Use a digest: a tag can change. |
| `profile` | `pq-required` | `pq-required`, `compat`, or `cnsa`. |
| `backend.address` | none, required | Your Service: `host:port`. |
| `backend.tls`, `backend.caSecret` | `off` | The backend hop. See [The backend hop](proxy-images.md#the-backend-hop). |
| `tls.secretName` | none | A `Secret` of the type `kubernetes.io/tls`. Required, unless cert-manager makes it. |
| `tls.certManager.enabled`, `.issuerRef`, `.dnsNames` | off | The chart makes a `Certificate`; cert-manager makes the `Secret`. Tested with cert-manager 1.21.3. |
| `service.type`, `service.port` | `ClusterIP`, `443` | The Service of the proxy. |
| `metrics.enabled` | off | Opens port 9145 with Prometheus metrics. |
| `metrics.serviceMonitor.enabled` | off | A `ServiceMonitor` for the Prometheus operator. Not tested with a running operator. |
| `backendNetworkPolicy.enabled`, `.podSelector`, `.port` | off | A `NetworkPolicy`: only the proxy pods can reach your backend pods. Your cluster network must enforce policies. Not tested in a cluster. |
| `env` | none | More `PQTK_*` variables of the image. |

What the tests show, in a `kind` cluster with Kubernetes 1.37:

- A probe pod negotiates `X25519MLKEM768` with the Service under `pq-required` and `compat`. Under `cnsa`, a client must offer a `cnsa` group: a `curl` with default groups does not connect.
- The chart refuses an install with a missing or wrong value.
- If the self-test of the proxy fails, the pod never becomes ready, and Helm reports the failure. No traffic reaches a proxy that did not prove its key exchange.
- The pod has no service account token, a read-only root file system, no capability, and a user with no rights. The key comes from the `Secret` mount only.

### A sidecar container in your own pod

A chart cannot add a container to a pod of another chart, and the toolkit has no admission webhook.
Copy the `pqtk` container from [`k8s/examples/sidecar-pod.yaml`](../k8s/examples/sidecar-pod.yaml) into your pod template. A test applies that file and proves the group.

Make your application listen on `127.0.0.1` only. Then the proxy is the one way into the pod. If it listens on each address, a client in the cluster can reach it with no TLS.

If your application has TLS only and no hybrid group, set `PQTK_BACKEND_TLS=local`. See [The backend hop](proxy-images.md#the-backend-hop).

## Part 3: The cluster audit

The audit is a `Job`. It lists the TLS endpoints of the cluster, makes real handshakes with each one from inside the cluster, and prints a report.

```
helm install audit charts/pqtk-audit \
  --set image.repository=registry.example/pqtk-audit --set image.digest=sha256:<64 hex>
kubectl wait --for=condition=complete --timeout=300s job/audit-pqtk-audit
kubectl logs job/audit-pqtk-audit
```

```
kind     namespace  name        endpoint                    group           class      result
-------  ---------  ----------  --------------------------  --------------  ---------  ------
Service  default    front-pqtk  front-pqtk.default.svc:443  X25519MLKEM768  hybrid     pass
Service  default    old         old.default.svc:443         X25519          classical  FAIL: ...
Service  default    old         old.default.svc:80          -               -          NO TLS: ...
```

The last line of the log is the same report as one JSON document.

| Kind | The endpoint that the audit tests |
|---|---|
| `Service` of the type `LoadBalancer` | Each TCP port. A Service does not say which port has TLS, so the probe decides. |
| `Ingress` with a `tls` section | The address of its status, port 443, with each TLS host as the server name. |
| `Gateway` | The address of its status, with the port of each HTTPS or TLS listener. |

- **The Job fails unless each endpoint passes the profile** (`profile`, default `pq-required`). `kubectl wait --for=condition=complete` then runs into its timeout; read the log.
- An object with no address stays in the report as `NOT TESTED`. The audit never leaves an endpoint out.
- The audit has a `ClusterRole` with `get` and `list` on `services`, `ingresses`, and `gateways`. It reads no `Secret`. A test asks the API server what the service account can do.
- With no access to the API, the audit prints no report and fails.

Limits of the audit:

- It tests from inside the cluster. A cloud load balancer in front of the cluster is not in the path.
- It does not see a TLS listener behind another kind of object: a `NodePort` Service, a `ClusterIP` Service, a host port.
- The Ingress and Gateway rows are tested with API objects in unit tests only, until the controller recipes exist.

## Part 4: Example policies

[`k8s/policies/`](../k8s/policies/) has one example rule in two forms:

| File | Form | State |
|---|---|---|
| `kgateway-pq-listener.yaml` | `ValidatingAdmissionPolicy` (Kubernetes 1.30 or later) | Tested: the API server of a `kind` cluster refuses a listener with no options, with TLS 1.2, or with a classical group first, and accepts a correct one. |
| `kyverno-kgateway-pq-listener.yaml` | Kyverno `ClusterPolicy` | **Not tested.** |

The rule refuses a Gateway of the class `kgateway` unless each listener that ends TLS has TLS 1.3 as its minimum and `X25519MLKEM768` first in its group list.

- **One rule covers one controller.** The Gateway API has no standard field for the TLS version or the groups. Envoy Gateway, Istio, and NGINX Gateway Fabric keep the setting in another object, so a rule for them must read that object.
- **A policy cannot see the negotiated group.** It reads a manifest, not a handshake. So the audit stays necessary.

## Limits

- The toolkit ships no ingress controller and forks none.
- Mesh-internal mTLS is covered only where the mesh has a setting for it.
- A cloud load balancer in front of the cluster is a different endpoint. Run the probe from outside the cluster also.
- The sidecar protects the hop to the pod. Traffic between the sidecar and the application stays inside the pod.
