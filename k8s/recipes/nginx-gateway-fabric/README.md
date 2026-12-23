# NGINX Gateway Fabric

| | |
|---|---|
| Controller version | v2.9.1 (the minimum that the project tested). Its data plane is nginx 1.31.10 with OpenSSL 3.5.9. |
| API | Gateway API |
| Setting | `SnippetsPolicy` with `ssl_protocols`, `ssl_ecdh_curve`, and `ssl_conf_command` |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | Not applicable. |

## What the test found

- **With no setting**, a Gateway of v2.9.1 negotiates `X25519MLKEM768` with a client that offers it. It also accepts a client with classical groups only.
- **The controller has no field for the group list.** The way is a snippet: nginx config text that the controller puts into the generated config.
- **With `pq.yaml`**, the Gateway passes `pqtk-probe check --profile pq-required` with no exception: the hybrid group only, and no AES-128 cipher suite.

## Apply

The snippets feature is off by default. Turn it on in the Helm values of the controller:

```
helm upgrade <release> oci://ghcr.io/nginx/charts/nginx-gateway-fabric -n nginx-gateway \
  --reuse-values --set nginxGateway.snippets.enable=true
kubectl apply -f pq.yaml
```

## Verify

```
pqtk-probe check --profile pq-required <address>:443 --sni <host>
```

## Limits

- **A snippet is raw nginx config.** Each person who can make a `SnippetsPolicy` can change the config of the data plane. Limit that right with RBAC.
- The snippet is in the `http` context: it covers each HTTPS listener of the Gateway. A `TLS` listener (the `stream` context) is not tested.
- The result is true for v2.9.1.
