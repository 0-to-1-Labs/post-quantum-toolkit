# Cilium (Gateway API)

| | |
|---|---|
| Controller version | v1.20.5, with cilium-envoy on Envoy 1.39.6 |
| API | Gateway API |
| Setting | **None.** |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | Not tested. This page is about the Gateway listener only. |

## What the test found

- A Gateway of Cilium v1.20.5 negotiates `X25519`: classical key exchange.
- A client that offers hybrid and PQ groups only cannot connect.
- The project found no setting for the key exchange groups: no CRD field, and no Helm value.

**So a Gateway of Cilium v1.20.5 cannot negotiate a hybrid group.** No recipe exists. The project recorded this for upstream (`specs/upstream-gaps.md`, UG-24).

Not tested: a `CiliumEnvoyConfig` that replaces the listener config.

## What you can do

- Put the [`pqtk-sidecar` chart](../../../docs/kubernetes.md#part-2-the-sidecar-chart) in front of the workload, and expose its Service in place of the Gateway route. TLS then ends in the PQTK proxy.
- Or run a second gateway controller with a tested recipe for the public listeners. Cilium stays the cluster network.

The test of this directory fails when a later Cilium version negotiates a hybrid group. Then this page changes.
