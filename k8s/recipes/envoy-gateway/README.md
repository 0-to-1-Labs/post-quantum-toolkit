# Envoy Gateway

| | |
|---|---|
| Controller version | v1.10.0 (the minimum that the project tested) |
| API | Gateway API |
| Setting | `ClientTrafficPolicy`: `spec.tls.ecdhCurves` and `spec.tls.minVersion` |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | Not applicable. The policy covers the listeners of the Gateway only. |

## What the test found

- **With no setting**, a Gateway of Envoy Gateway v1.10.0 negotiates `X25519MLKEM768` with a client that offers it. It also accepts a client with classical groups only.
- **With `pq.yaml`**, the Gateway negotiates `X25519MLKEM768` and refuses a client with classical groups only.

So you need the recipe only to refuse classical clients. Read the [client compatibility matrix](../../../docs/client-compatibility.md) first: each client with no hybrid group loses its connection.

## Apply

```
kubectl apply -f pq.yaml
```

Change `targetRefs` to the name of your Gateway. The policy is in the namespace of the Gateway.

## Verify

```
pqtk-probe check --profile pq-required --allow-aes128-tls13 <address>:443 --sni <host>
```

Or run the [cluster audit](../../../docs/kubernetes.md#part-3-the-cluster-audit).

## Limits

- Envoy accepts `TLS_AES_128_GCM_SHA256` in TLS 1.3, and no setting changes that. So the check needs `--allow-aes128-tls13`.
- The result is true for v1.10.0. A later version can have another default.
