# pqtk-haproxy

The official HAProxy image with one added layer: a TLS policy, and a proof at startup.
The image ends TLS with a hybrid group and sends the request to your backend. Your application does not change.

Status: milestone M3. The image is not signed yet. Do not use it in production.

## What you get

- HAProxy and OpenSSL 3.5 from the official image `haproxy:3.3` and `haproxy:lts`, pinned by digest. The image does not rebuild or patch them.
- Three profiles from one data file (`profiles.toml`). This image supports `compat`, `pq-required`, and `cnsa`.
- A self-test at each start. It makes real TLS handshakes against the local listener and reads the negotiated group.
  It also proves that the server selects a hybrid group when a client sends a classical key share only.
  If the test cannot prove the profile, the container prints the reason and exits with a non-zero code.
- A JSON access log on stdout, with the same field names in every image.
- One line at startup for each active limit.

## Quick start

```
docker compose -f images/haproxy/compose.yaml up -d
docker compose -f images/haproxy/compose.yaml logs pqtk-haproxy | grep -E 'self-test|limit'
```

Expected first line:

```
pqtk-haproxy: self-test PASS: HAProxy 3.3.19-0cd243e, OpenSSL 3.5.9, profile pq-required, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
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
| `PQTK_PROFILE` | `pq-required` | `compat`, `pq-required`, and `cnsa`. See "Profiles". `compat` is an explicit choice for old clients. |
| `PQTK_CERT`, `PQTK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | Certificate and key paths. The user with uid 101 must be able to read both. |
| `PQTK_SECOND_CERT`, `PQTK_SECOND_KEY` | none | A second certificate for the same listener, for the move from a classical private PKI. One of the two keys must be ML-DSA and the other classical. See `docs/private-pki.md`. |
| `PQTK_LISTEN` | `8443` | The TLS port. It must be above 1024. |
| `PQTK_SELFTEST` | `on` | `off` skips the self-test. The container then has no proof, and it says so. |
| `PQTK_FALLBACK_GROUPS` | `secp384r1` | `compat` only. Replaces the classical fallback list. Groups separated by `:`. An empty value removes the fallback. It cannot remove the hybrid groups. |
| `PQTK_BACKEND_TLS` | `off` | `off`, `on`, or `verify`. See "The backend hop". |
| `PQTK_BACKEND_CA` | `/etc/ssl/certs/ca-certificates.crt` | The trust roots for `PQTK_BACKEND_TLS=verify`, as a PEM file. |
| `PQTK_MODE` | `http` | This image supports `http` and `tcp`. `tcp` ends TLS and passes the byte stream to the backend. |
| `PQTK_METRICS` | `off` | `on` opens port 9145 with Prometheus metrics. See "Metrics". |
| `PQTK_SERVICE` | the container host name | The value of `service` in each access log line. |
| `PQTK_CONFIG` | not set | The path of your own native config file. See "Your own config file". |
| `PQTK_ACME` | `off` | Not available in `pqtk-haproxy`: `on` stops the container. Only `pqtk-caddy` has an ACME client. |

The image runs as uid 101 and gid 101. It needs no root rights and no Linux capability.
It runs with `--cap-drop ALL`, `--security-opt no-new-privileges`, and a read-only root file system; it writes below `/tmp` only, so give it a `tmpfs` there.

## Profiles

| Profile | What the server accepts |
|---|---|
| `compat` | Your explicit choice, for old clients. Hybrid groups first, then a classical fallback (`secp384r1`). TLS 1.3 and TLS 1.2. The fallback connections and every TLS 1.2 connection have no protection against an attack on classical key exchange. |
| `pq-required` | Hybrid groups only. TLS 1.3 only. A client with classical groups only gets a handshake failure. |
| `cnsa` | `MLKEM1024` first, then `SecP384r1MLKEM1024`. TLS 1.3 and `TLS_AES_256_GCM_SHA384` only. A best effort; not a compliance claim. Available in `pqtk-nginx` and `pqtk-haproxy` only. |

The group list comes from `profiles.toml`. For `compat` this image renders it as `X25519MLKEM768:SecP256r1MLKEM768/secp384r1` (`ssl-default-bind-curves`).
No profile permits AES-128, a CBC suite, TLS 1.0, or TLS 1.1.

## The access log

Stdout carries one JSON object per request. Status messages and errors go to stderr.

```
{"time":"2026-12-04T05:10:11Z","service":"web","client_addr":"172.18.0.1","tls_version":"TLSv1.3","tls_group":"X25519MLKEM768","tls_cipher":"TLS_AES_256_GCM_SHA384","method":"GET","path":"\/","status":200}
```

`tls_group` is the negotiated group, in HAProxy spelling, always upper case: `SECP384R1`, `SECP256R1MLKEM768`.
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

Send `SIGHUP` to the container (`docker kill -s HUP <container>`). The proxy reads its config and the certificate files again.
The project's tests make 500 requests during three reloads and see no failed request.
The image runs the self-test again after the reload. If that self-test fails, the container stops with a non-zero exit code.
If the proxy does not accept the new certificate or key, the image refuses the reload and the old state stays.

## Metrics

`PQTK_METRICS=on` opens port 9145. `GET /metrics` returns the Prometheus text format; every other path returns 404.
The built-in Prometheus exporter of HAProxy.
The port has no TLS and no login. Publish it on a private network only.

## Your own config file

Mount your file and set `PQTK_CONFIG` to its path. A full `haproxy.cfg`. The image starts it in master-worker mode.
The image does not render a config then. It ignores `PQTK_BACKEND`, `PQTK_BACKEND_TLS`, `PQTK_MODE`, `PQTK_METRICS`, and `PQTK_FALLBACK_GROUPS`.
The self-test still runs against `PQTK_LISTEN` with `PQTK_PROFILE`. A config that fails the profile stops the container.

## The FIPS variant

A second image, `pqtk-haproxy` with a tag that ends in `-fips`, holds the OpenSSL FIPS Provider 3.5.9 and runs it in FIPS mode.
Build it with the target `haproxy-fips`:

```sh
docker build -f images/Dockerfile --target haproxy-fips -t pqtk-haproxy:dev-fips .
```

**This image is not FIPS 140-3 validated.** It holds the OpenSSL FIPS Provider 3.5.9, built from the source of CMVP certificate 5586, and the provider runs in FIPS mode. The certificate does not list this environment (Debian 13, a container).
The certificate lists Ubuntu 22.04, Ubuntu 24.04, Debian 11, and Debian 12 on Intel and AMD processors, with no container. Ask your auditor what your environment needs. The image is a start for that work; it is not a compliance claim.

What the variant does:

- The build makes `fips.so` from the unmodified OpenSSL 3.5.9 source archive, with the commands of the security policy, and checks the SHA-256 of the archive. The proxy and its TLS library stay the files of the official image.
- At each start, the entrypoint compares the module file with the build, runs the install step of the module (its self-tests), and turns FIPS mode on for the proxy. Then it checks that the proxy accepts `secp384r1` and refuses `X25519`. If one step fails, the container stops before it listens.
- The settings, the profiles, and the group order equal the standard image. `X25519MLKEM768` is first: the module allows X25519 inside that hybrid group.
- The startup line names the module: `OpenSSL FIPS Provider 3.5.9 in FIPS mode`.

What differs from the standard image:

- A group list with standalone `X25519` or `X448` stops the container. Do not put them in `PQTK_FALLBACK_GROUPS`.
- The module has no ChaCha20-Poly1305. A client that offers ChaCha20 cipher suites only cannot connect.
- The backend hop uses the same module. A backend that offers `X25519` only fails.
- Your own config file (`PQTK_CONFIG`) runs in FIPS mode also.
- The image replaces a value of `OPENSSL_CONF` and says so.
- The self-test client is `pqtk-probe`. It is not the FIPS module. It proves the negotiated group, not a validation state.
- The module stays at version 3.5.9 until a new certificate exists. A fix in a later OpenSSL release does not reach the module.

## Limits

Read these before you rely on the image.

1. PQ key exchange protects confidentiality. It does not protect authentication. Your certificate stays classical on the public web: a public CA cannot issue a PQ certificate, and no setting of this image changes that. A classical certificate is the weakest part of a PQ connection.
2. The image protects the client-to-proxy hop only. The proxy-to-backend hop needs its own protection: a private network, or `PQTK_BACKEND_TLS`.
3. The default profile is `pq-required`. The `compat` profile is your explicit choice: it permits classical connections for old clients. Those connections have no PQ protection: they have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection. The startup output says so, and the access log shows each one.
4. Hybrid handshakes are larger. Some old network devices drop them.
5. This image does not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard. That includes the `cnsa` profile.
6. A classical certificate can be forged by an attacker who can attack its signature algorithm; a larger key does not change that. PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live.
7. A secret that crossed a classical connection before the change stays exposed. Rotate such secrets.

Limits of `pqtk-haproxy`:

- The self-test uses one client library (rustls). It cannot offer `secp521r1`, `X448`, a finite-field group, or `SecP384r1MLKEM1024`. Under `cnsa` it proves `MLKEM1024` only. `pqtk-probe check --cross-check` tests the other groups with a local `openssl`; the image holds both programs.
- A failed handshake and a malformed request are text lines on stderr. They are not in the access log. Each start writes some of these lines: the self-test makes handshakes that the server must refuse.
- The image has no IPv6 listener.

Limits of every image in this version:

- The self-test proves the local listener only. A load balancer in front of the container can still end TLS with a classical group. Run the probe from outside also.
- The self-test cannot offer a TLS 1.2 suite with RSA key exchange or a CBC suite. The cipher setting excludes them. The project's tests prove a CBC refusal with OpenSSL. A suite with RSA key exchange is not tested.
- Session tickets and session resumption follow the HAProxy defaults.
- TLS 1.0 and TLS 1.1 are off. The project's tests prove that with an OpenSSL 1.1.1 client.
- `linux/arm64` and `linux/amd64` are tested, each on its own CI runner. No multi-arch image is published yet.
- The image has a shell, because the entrypoint is a shell script.
- A weak certificate (for example RSA 2048, or a SHA-256 signature) does not stop the container. The startup output names it. See `docs/certificates.md`.
