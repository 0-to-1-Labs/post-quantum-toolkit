# Traefik

| | |
|---|---|
| Controller version | v3.8.0, chart 43.1.0 (the minimum that the project tested) |
| API | Gateway API: no setting. Ingress: a `TLSOption`. |
| Setting | `TLSOption`: `spec.curvePreferences` and `spec.minVersion` |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | Not applicable. |

## What the test found

- **With no setting**, Traefik v3.8.0 negotiates `X25519MLKEM768` with a client that offers it, on a Gateway listener and on an Ingress. It also accepts a client with classical groups only.
- **A Gateway API listener has no TLS options in v3.8.0.** A `TLSOption`, also one with the name `default`, does not change it. So a Gateway of Traefik cannot refuse a classical client today. The project recorded this for upstream (`specs/upstream-gaps.md`, UG-22).
- **An Ingress with `pq.yaml`** negotiates `X25519MLKEM768` and refuses a client with classical groups only.

## Apply (Ingress)

```
kubectl apply -f pq.yaml
```

Then add the annotation to your Ingress, as in `ingress-example.yaml`:

```
traefik.ingress.kubernetes.io/router.tls.options: <namespace of the TLSOption>-pqtk-pq@kubernetescrd
```

## Verify

```
pqtk-probe check --profile pq-required --allow-aes128-tls13 <address>:443 --sni <host>
```

Test each host name. The options are per router: another host on the same port can still accept a classical client.

## Limits

- Traefik accepts `TLS_AES_128_GCM_SHA256` in TLS 1.3. Go has no setting for the TLS 1.3 cipher suites.
- The result is true for v3.8.0.
