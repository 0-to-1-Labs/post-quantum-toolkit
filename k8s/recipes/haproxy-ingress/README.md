# HAProxy Ingress

| | |
|---|---|
| Controller version | v0.16.4 (the minimum that the project tested). Its data plane is HAProxy 2.8.32 with OpenSSL 3.5.9. |
| API | Ingress. The project did not test the Gateway API support of this controller. |
| Setting | Three keys of the controller ConfigMap: `config-global`, `ssl-options`, `ssl-cipher-suites` |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | Not applicable. |

## What the test found

- **With no setting**, v0.16.4 negotiates `X25519MLKEM768` with a client that offers it. It also accepts a client with classical groups only.
- **With `pq-values.yaml`**, the controller passes `pqtk-probe check --profile pq-required` with no exception: the hybrid group only, and no AES-128 cipher suite.

## Apply

```
helm upgrade <release> haproxy-ingress/haproxy-ingress -n <namespace> --reuse-values -f pq-values.yaml
```

The values are for the complete controller: each TLS host gets them.

## Verify

```
pqtk-probe check --profile pq-required <address>:443 --sni <host>
```

## Limits

- `config-global` is raw HAProxy config. Each person who can change the ConfigMap can change the data plane.
- The result is true for v0.16.4.
