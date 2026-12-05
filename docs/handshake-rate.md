# Handshake rate with and without a hybrid group

Plan task M3.14. `tools/loadtest.py` wrote this file. It is a measurement, not a pass/fail test.

Date: 2026-12-03. Docker host: 4 CPUs, aarch64, Ubuntu 24.04.4 LTS. Test host: Darwin arm64.
Client: OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026). Time of each run: 10 seconds.

## Result

Full TLS 1.3 handshakes per second, from one client that makes one handshake after the other.
The last column is the hybrid rate divided by the `X25519` rate.

| Image | `X25519MLKEM768` | `X25519` | `secp384r1` | Hybrid / `X25519` |
|---|---|---|---|---|
| `pqtk-nginx` | 1218 | 1473 | 906 | 0.83 |
| `pqtk-haproxy` | 1263 | 1409 | 882 | 0.90 |
| `pqtk-caddy` | 1264 | 1415 | 852 | 0.89 |
| `pqtk-envoy` | 1189 | 1282 | 722 | 0.93 |

## How to read it

- **One client, one connection at a time.** The number shows the cost of one handshake on this host. It is not the capacity of the proxy. A proxy serves many clients at the same time, on all CPUs.
- **Client and server share the host.** The client's own work is in each number: the client makes the ML-KEM key pair and the X25519 key pair.
- **The certificate is ECDSA P-384 in each run.** The signature is a large part of each handshake, so it hides part of the difference between the groups.
- **Each handshake is a full handshake.** Real clients resume sessions, and a resumed session does no key exchange with the certificate.
- **The numbers change from run to run.** A difference of a few percent means nothing. Run the script on your own hardware before you plan capacity.
- The proxies ran under `compat` with `PQTK_FALLBACK_GROUPS=secp384r1:X25519`, for this measurement only. `compat` is not the default profile, and its default fallback list has no `X25519`.

What the table does show: a hybrid handshake costs more than an `X25519` handshake, and the same order of magnitude.
`secp384r1`, the default classical fallback of `compat`, is itself slower than `X25519`.

## How to repeat it

```
docker build -f images/Dockerfile --target nginx -t pqtk-nginx:dev .    # and haproxy, caddy, envoy
uv run python tools/loadtest.py --seconds 10
```
