# Contour

| | |
|---|---|
| Controller version | v1.33.8, with Envoy v1.38.9 |
| API | Gateway API |
| Setting | **None.** |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | Not applicable. |

## What the test found

- A Gateway of Contour v1.33.8 negotiates `X25519`: classical key exchange.
- A client that offers hybrid and PQ groups only cannot connect.
- Contour has settings for the TLS version and the cipher suites, and none for the key exchange groups.

**So a Gateway of Contour v1.33.8 cannot negotiate a hybrid group.** No recipe exists. The project recorded this for upstream (`specs/upstream-gaps.md`, UG-23).

## What you can do

- Put the [`pqtk-sidecar` chart](../../../docs/kubernetes.md#part-2-the-sidecar-chart) in front of the workload, and expose its Service in place of the Contour route. TLS then ends in the PQTK proxy, not in Contour.
- Or move the listener to a controller with a tested recipe.

The test of this directory fails when a later Contour version negotiates a hybrid group. Then this page changes.
