# Istio (gateway)

| | |
|---|---|
| Controller version | 1.32.1 (the minimum that the project tested) |
| API | Gateway API |
| Setting | `meshConfig.tlsDefaults.ecdhCurves` and `.minProtocolVersion`, a Helm value of istiod |
| Confidence | Tested in a `kind` cluster on 2026-12-06 |
| Mesh-internal mTLS | **Not covered.** See below. |

## What the test found

- **With no setting**, a Gateway of Istio 1.32.1 negotiates `X25519MLKEM768` with a client that offers it. It also accepts a client with classical groups only.
- **With `pq-values.yaml`**, the Gateway negotiates `X25519MLKEM768` and refuses a client with classical groups only. The setting is for the complete mesh: each gateway listener gets it.

## Apply

```
helm upgrade istiod <the istiod chart> -n istio-system --reuse-values -f pq-values.yaml
```

`install.sh` shows the install from the charts of the release archive. The Helm index of Istio had no chart of 1.32.1 on 2026-12-06.

## Verify

```
pqtk-probe check --profile pq-required --allow-aes128-tls13 <address>:443 --sni <host>
```

## Mesh-internal mTLS

The setting does not cover the traffic between sidecars. The Istio API reference of release 1.32 says: "Mesh mTLS does not respect ECDH curves."
The project did not test which group two sidecars negotiate. Do not read this recipe as a statement about that traffic.

## Limits

- Envoy accepts `TLS_AES_128_GCM_SHA256` in TLS 1.3. So the check needs `--allow-aes128-tls13`.
- The setting `COMPLIANCE_POLICY=pqc` of istiod is not tested here.
- The result is true for 1.32.1.
