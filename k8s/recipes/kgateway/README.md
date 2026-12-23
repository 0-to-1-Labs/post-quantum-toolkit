# kgateway

| | |
|---|---|
| Controller version | v2.5.2 (the minimum that the project tested) |
| API | Gateway API |
| Setting | `spec.listeners[].tls.options` of the Gateway: `kgateway.dev/ecdh-curves`, `kgateway.dev/min-tls-version` |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | Not applicable. |

## What the test found

- **With no setting, a Gateway of kgateway v2.5.2 has no hybrid group.** It negotiates `X25519`, and a client that offers hybrid and PQ groups only cannot connect.
- **With the two options**, the listener negotiates `X25519MLKEM768` and refuses a client with classical groups only.

So this controller needs the recipe for any PQ key exchange.

## Apply

Add the options to each HTTPS listener of your Gateway, as in `gateway-example.yaml`. For a Gateway that exists, with the listener at index 0:

```
kubectl patch gateway <name> --type=json --patch-file pq-patch.json
```

To keep classical clients for a time, give a list in your order: `X25519MLKEM768,X25519,P-256`.

## Verify

```
pqtk-probe check --profile pq-required --allow-aes128-tls13 <address>:443 --sni <host>
```

## Limits

- The options are per listener. A listener with no options stays classical.
- Envoy accepts `TLS_AES_128_GCM_SHA256` in TLS 1.3. So the check needs `--allow-aes128-tls13`.
- The result is true for v2.5.2.
