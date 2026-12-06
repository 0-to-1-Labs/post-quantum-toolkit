# pqtk-envoy

The official Envoy image with one added layer: a TLS policy, and a proof at startup.
The image ends TLS with a hybrid group and sends the request to your backend. Your application does not change.

Status: milestone M3. The image is not signed yet. Do not use it in production.

## What you get

- Envoy and BoringSSL from the official image `envoyproxy/envoy:v1.39-latest`, pinned by digest. The image does not rebuild or patch them.
- Three profiles from one data file (`profiles.toml`). This image supports `compat` and `pq-required`.
- A self-test at each start. It makes real TLS handshakes against the local listener and reads the negotiated group.
  It also proves that the server selects a hybrid group when a client sends a classical key share only.
  If the test cannot prove the profile, the container prints the reason and exits with a non-zero code.
- A JSON access log on stdout, with the same field names in every image.
- One line at startup for each active limit.

## Quick start

```
docker compose -f images/envoy/compose.yaml up -d
docker compose -f images/envoy/compose.yaml logs pqtk-envoy | grep -E 'self-test|limit'
```

Expected first line:

```
pqtk-envoy: self-test PASS: Envoy 1.39.6, BoringSSL, profile pq-required, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
```

Check it from outside the container, with two different clients:

```
pqtk-probe tls localhost:8443 --json
openssl s_client -connect localhost:8443 -brief </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Peer Temp Key'
```

`openssl` must be version 3.5 or later. An older client cannot offer a hybrid group. The default profile, `pq-required`, refuses it. Under `compat` it gets the classical fallback, and that connection is not protected.

The Compose example makes a self-signed test certificate. For real use, mount your own certificate and key.

## Settings

The variables are the same in every image.

| Variable | Default | Meaning |
|---|---|---|
| `PQTK_BACKEND` | required | The backend address: `host:port`, or `unix:/absolute/path` for a Unix socket. A Unix socket takes `PQTK_BACKEND_TLS=off` only. |
| `PQTK_PROFILE` | `pq-required` | `compat` and `pq-required`. See "Profiles". `compat` is an explicit choice for old clients. |
| `PQTK_CERT`, `PQTK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | Certificate and key paths. The user with uid 101 must be able to read both. |
| `PQTK_SECOND_CERT`, `PQTK_SECOND_KEY` | none | A second certificate for the same listener, for the move from a classical private PKI. One of the two keys must be ML-DSA and the other classical. See `docs/private-pki.md`. |
| `PQTK_LISTEN` | `8443` | The TLS port. It must be above 1024. |
| `PQTK_SELFTEST` | `on` | `off` skips the self-test. The container then has no proof, and it says so. |
| `PQTK_FALLBACK_GROUPS` | `secp384r1` | `compat` only. Replaces the classical fallback list. Groups separated by `:`. An empty value removes the fallback. It cannot remove the hybrid groups. |
| `PQTK_BACKEND_TLS` | `off` | `off`, `on`, or `verify`. See "The backend hop". |
| `PQTK_BACKEND_CA` | `/etc/ssl/certs/ca-certificates.crt` | The trust roots for `PQTK_BACKEND_TLS=verify`, as a PEM file. |
| `PQTK_MODE` | `http` | This image supports `http` only. `tcp` ends TLS and passes the byte stream to the backend. |
| `PQTK_METRICS` | `off` | `on` opens port 9145 with Prometheus metrics. See "Metrics". |
| `PQTK_SERVICE` | the container host name | The value of `service` in each access log line. |
| `PQTK_CONFIG` | not set | The path of your own native config file. See "Your own config file". |
| `PQTK_ACME` | `off` | Not available in `pqtk-envoy`: `on` stops the container. Only `pqtk-caddy` has an ACME client. |

The image runs as uid 101 and gid 101. It needs no root rights and no Linux capability.
It runs with `--cap-drop ALL`, `--security-opt no-new-privileges`, and a read-only root file system; it writes below `/tmp` only, so give it a `tmpfs` there.

## Profiles

| Profile | What the server accepts |
|---|---|
| `compat` | Your explicit choice, for old clients. Hybrid groups first, then a classical fallback (`secp384r1`). TLS 1.3 and TLS 1.2. The fallback connections and every TLS 1.2 connection have no protection against an attack on classical key exchange. |
| `pq-required` | Hybrid groups only. TLS 1.3 only. A client with classical groups only gets a handshake failure. |
| `cnsa` | `MLKEM1024` first, then `SecP384r1MLKEM1024`. TLS 1.3 and `TLS_AES_256_GCM_SHA384` only. A best effort; not a compliance claim. Available in `pqtk-nginx` and `pqtk-haproxy` only. |

The group list comes from `profiles.toml`. For `compat` this image renders it as `ecdh_curves: [X25519MLKEM768, P-384]`.
No profile permits AES-128, a CBC suite, TLS 1.0, or TLS 1.1.

## The access log

Stdout carries one JSON object per request. Status messages and errors go to stderr.

```
{"client_addr":"172.18.0.1","method":"GET","path":"/","service":"web","status":200,"time":"2026-12-04T05:10:11Z","tls_cipher":"TLS_AES_256_GCM_SHA384","tls_group":"X25519MLKEM768","tls_version":"TLSv1.3"}
```

`tls_group` is the negotiated group, in BoringSSL spelling: `P-384` for `secp384r1`.
The alias table in `profiles.toml` maps each spelling to one name. `schemas/access-log.v1.json` is the schema of the line.
The line has no query string and no header value. In `tcp` mode it has no `method`, `path`, or `status`.

## The backend hop

With `PQTK_BACKEND_TLS=off` the proxy sends plain traffic to the backend. Keep that hop on a private network.

`on` and `verify` use TLS 1.3 to the backend and offer the first tier of the profile only (the hybrid groups).
A backend with no hybrid group fails the connection; this hop has no classical fallback.

- `on` encrypts and accepts every certificate. It does not stop an active attacker.
- `verify` checks the certificate chain against `PQTK_BACKEND_CA` and the name against the host part of `PQTK_BACKEND`.

The startup self-test does not test this hop. Read the backend's own log, or run `pqtk-probe` against the backend.

## Reload

`pqtk-envoy` has no reload. A `SIGHUP` prints one line and changes nothing. Restart the container to read a new certificate.

## Metrics

`PQTK_METRICS=on` opens port 9145. `GET /metrics` returns the Prometheus text format; every other path returns 404.
The Prometheus output of the Envoy admin interface, path `/stats/prometheus`. The admin interface itself listens on a Unix socket only.
The port has no TLS and no login. Publish it on a private network only.

## Your own config file

Mount your file and set `PQTK_CONFIG` to its path. A full Envoy bootstrap file in YAML.
The image does not render a config then. It ignores `PQTK_BACKEND`, `PQTK_BACKEND_TLS`, `PQTK_MODE`, `PQTK_METRICS`, and `PQTK_FALLBACK_GROUPS`.
The self-test still runs against `PQTK_LISTEN` with `PQTK_PROFILE`. A config that fails the profile stops the container.

## Limits

Read these before you rely on the image.

1. PQ key exchange protects confidentiality. It does not protect authentication. Your certificate stays classical on the public web: a public CA cannot issue a PQ certificate, and no setting of this image changes that. A classical certificate is the weakest part of a PQ connection.
2. The image protects the client-to-proxy hop only. The proxy-to-backend hop needs its own protection: a private network, or `PQTK_BACKEND_TLS`.
3. The default profile is `pq-required`. The `compat` profile is your explicit choice: it permits classical connections for old clients. Those connections have no PQ protection: they have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection. The startup output says so, and the access log shows each one.
4. Hybrid handshakes are larger. Some old network devices drop them.
5. This image does not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard. That includes the `cnsa` profile.
6. A classical certificate can be forged by an attacker who can attack its signature algorithm; a larger key does not change that. PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live.
7. A secret that crossed a classical connection before the change stays exposed. Rotate such secrets.

Limits of `pqtk-envoy`:

- **Envoy cannot verify a backend certificate chain under an SLH-DSA root.** With `PQTK_BACKEND_TLS=verify`, Envoy verifies a backend with an ML-DSA chain. It refuses a chain whose root signs with SLH-DSA, because BoringSSL has no SLH-DSA verification. `pqtk-nginx` and `pqtk-haproxy` verify both.
- **An ML-DSA private key must have the seed-only form.** Envoy serves an ML-DSA certificate (tested with Envoy 1.39.6). It refuses the key file that OpenSSL writes by default, with the message `PRIVATE_KEY_WAS_NOT_SEED`, and the container stops. Convert the key once: `openssl pkey -in key.pem -provparam ml-dsa.output_formats=seed-only -out key-seed.pem`.
- **Envoy accepts `TLS_AES_128_GCM_SHA256` in TLS 1.3, and no setting changes that.** BoringSSL fixes the TLS 1.3 cipher suites. The image applies the profile's cipher list in TLS 1.2 only. For the full cipher policy, use `pqtk-nginx` or `pqtk-haproxy`.
- **Envoy supports one hybrid group only: `X25519MLKEM768`.** It rejects `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
- **The `cnsa` profile is not available.** The image exits with a non-zero code and names the reason.
- **Without an explicit group list, Envoy offers no hybrid group.** The image always renders the list. If you mount your own config with `PQTK_CONFIG` and forget `ecdh_curves`, the self-test stops the container.
- **No stream mode.** `PQTK_MODE=tcp` stops the container before it listens.
- **No reload.** A `SIGHUP` prints one line and changes nothing. Restart the container to read a new certificate.
- The status line names `BoringSSL` with no version, because Envoy prints none.

Limits of every image in this version:

- The self-test proves the local listener only. A load balancer in front of the container can still end TLS with a classical group. Run the probe from outside also.
- The self-test cannot offer a TLS 1.2 suite with RSA key exchange or a CBC suite. The cipher setting excludes them. The project's tests prove a CBC refusal with OpenSSL. A suite with RSA key exchange is not tested.
- Session tickets and session resumption follow the Envoy defaults.
- TLS 1.0 and TLS 1.1 are off. The project's tests prove that with an OpenSSL 1.1.1 client.
- `linux/arm64` and `linux/amd64` are tested, each on its own CI runner. No multi-arch image is published yet.
- The image has a shell, because the entrypoint is a shell script.
- A weak certificate (for example RSA 2048, or a SHA-256 signature) does not stop the container. The startup output names it. See `docs/certificates.md`.
