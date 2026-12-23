# The proxy images

A proxy image puts PQ key exchange in front of a workload with no code change.
Each image is the official upstream image with one added layer: an entrypoint, a config template, `profiles.toml`, and the probe.
The project does not rebuild or patch a proxy.

## Why an image, when the official image can do it?

The official nginx, HAProxy, Caddy, and Envoy images can already negotiate `X25519MLKEM768`. The build is not the gap.
The gap is policy and proof. A project image adds five things:

1. A pinned, tested version of the proxy and its TLS library.
2. A profile, applied from one data file.
3. Hybrid preference: the server selects the hybrid group also when the client sends a classical key share first.
4. A refusal of classical clients, by default (`pq-required`).
5. A proof at each start, and a log field for each connection.

## The four images

| Image | Base | TLS library | Profiles | Logs the group | Limits TLS 1.3 ciphers |
|---|---|---|---|---|---|
| [`pqtk-nginx`](../images/nginx/README.md) | Official `nginx`, mainline and stable | OpenSSL 3.5 | `compat`, `pq-required`, `cnsa` | Yes | Yes |
| [`pqtk-haproxy`](../images/haproxy/README.md) | Official `haproxy`, 3.3 and LTS | OpenSSL 3.5 | `compat`, `pq-required`, `cnsa` | Yes, in upper case | Yes |
| [`pqtk-caddy`](../images/caddy/README.md) | Official `caddy` | Go `crypto/tls` | `compat`, `pq-required` | **No** | **No** |
| [`pqtk-envoy`](../images/envoy/README.md) | Official `envoyproxy/envoy` | BoringSSL | `compat`, `pq-required` | Yes, with BoringSSL names (`P-384`) | **No** |

Each image has its own README with the limits of that proxy. Read it before you select an image.

**Which one?** If you have no preference, use `pqtk-nginx` or `pqtk-haproxy`. They apply every profile, the full group lists, and the full cipher policy.
`pqtk-caddy` and `pqtk-envoy` support one hybrid group (`X25519MLKEM768`), and they accept `TLS_AES_128_GCM_SHA256` in TLS 1.3.

## Run one

```
docker compose -f images/nginx/compose.yaml up -d
docker compose -f images/nginx/compose.yaml logs pqtk-nginx | grep -E 'self-test|limit'
```

Each image directory has a `compose.yaml` that puts the image in front of a sample HTTP backend.
[Getting started](getting-started.md) goes through the example step by step.

To build an image alone:

```
docker build -f images/Dockerfile --target nginx -t pqtk-nginx:dev .
```

The targets are `nginx`, `haproxy`, `caddy`, `envoy`, and `probe`.

## Settings

The variables are the same in every image, with the same meaning.

| Variable | Default | Meaning |
|---|---|---|
| `PQTK_BACKEND` | required | The backend address: `host:port`, or `unix:/absolute/path` for a Unix socket. |
| `PQTK_PROFILE` | `pq-required` | `pq-required`, `compat`, or `cnsa`. See [Profiles](profiles.md). `compat` is an explicit choice for old clients. |
| `PQTK_CERT`, `PQTK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | Certificate and key paths. |
| `PQTK_SECOND_CERT`, `PQTK_SECOND_KEY` | none | A second certificate for the same listener, for the move from a classical private PKI. One of the two keys must be ML-DSA and the other classical. See [Private PKI](private-pki.md#move-from-a-classical-pki). |
| `PQTK_LISTEN` | `8443` | The TLS listen port. It must be above 1024. |
| `PQTK_SELFTEST` | `on` | `off` skips the startup self-test. The container then has no proof, and it says so. |
| `PQTK_FALLBACK_GROUPS` | `secp384r1` | `compat` only. Replaces the classical fallback list. Groups separated by `:`. An empty value removes the fallback. |
| `PQTK_BACKEND_TLS` | `off` | `off`, `on`, `verify`, or `local`. See [The backend hop](#the-backend-hop). `local` is classical TLS with no certificate check, and only for a backend at `127.0.0.1`, `::1`, or `localhost`: an old server on the same host, or another container of the same pod. |
| `PQTK_BACKEND_CA` | `/etc/ssl/certs/ca-certificates.crt` | A PEM file with the trust roots for `PQTK_BACKEND_TLS=verify`. |
| `PQTK_MODE` | `http` | `http` or `tcp`. `tcp` ends TLS and passes the byte stream to the backend. `pqtk-nginx` and `pqtk-haproxy` only. In the http mode each image offers HTTP/2 and HTTP/1.1 to the client; the backend gets HTTP/1.1. |
| `PQTK_ALPN` | not set | For `PQTK_MODE=tcp` only: a list of ALPN protocol names with commas, for example `postgresql`. Set it for a client that needs a protocol name from the server, such as `libpq` with `sslnegotiation=direct`. |
| `PQTK_METRICS` | `off` | `on` opens port 9145 with Prometheus metrics. |
| `PQTK_SERVICE` | the container host name | The value of `service` in each access log line. |
| `PQTK_CONFIG` | not set | The path of your own native config file. See [Your own config file](#your-own-config-file). |
| `PQTK_ACME` | `off` | `pqtk-caddy` only. `on` makes Caddy get its certificate with ACME. |

A value that goes into the config must match a small character set. A value that does not match stops the container.

### What an image refuses

An image that cannot apply a setting stops **before it listens**, with a non-zero exit code and the reason. Examples:

- `PQTK_PROFILE=cnsa` on `pqtk-caddy` or `pqtk-envoy`.
- `PQTK_MODE=tcp` on `pqtk-caddy` or `pqtk-envoy`.
- `PQTK_ACME=on` on every image other than `pqtk-caddy`.
- `PQTK_ALPN` in the http mode, or with a value that is not a list of protocol names.
- `PQTK_BACKEND_TLS` other than `off` with a Unix socket backend.
- A `PQTK_FALLBACK_GROUPS` value with a group that is not a known classical group, or that the proxy does not support.

## The startup sequence

1. The entrypoint checks the variables and renders the native config. The group list comes from `pqtk-probe profile`, which reads `profiles.toml`.
2. It validates the config with the proxy's own check command.
3. It starts the proxy.
4. It runs `pqtk-probe check` against the local listener, with the profile.
5. If the check fails, it prints the reason, stops the proxy, and exits with a non-zero code.
6. It prints one line: the proxy version, the TLS library version, the profile, the negotiated group, and the cipher suite.
7. It prints one line for each active limit.

```
pqtk-envoy: self-test PASS: Envoy 1.39.6, BoringSSL, profile pq-required, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
pqtk-envoy: limit: pqtk-envoy accepts TLS_AES_128_GCM_SHA256 in TLS 1.3, and no setting changes that. For the full cipher policy, use pqtk-nginx or pqtk-haproxy.
```

When `PQTK_PROFILE` is not set, the image prints one note also:

```
pqtk-envoy: note: PQTK_PROFILE is not set. The default is pq-required: this proxy refuses every classical handshake. For old clients, set PQTK_PROFILE=compat; those connections then have no protection against an attack on classical key exchange.
```

With `PQTK_PROFILE=compat`, your explicit choice, the image prints this limit line:

```
pqtk-envoy: limit: classical fallback is ON (secp384r1): these connections have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.
```

[Getting started](getting-started.md#what-happens-at-startup) has a diagram of this sequence.

The limit lines an image can print:

| Limit line | When |
|---|---|
| Classical fallback is ON | Under `compat`, with a fallback list that is not empty. |
| The image accepts AES-128 in TLS 1.3 | On `pqtk-caddy` and `pqtk-envoy`, always. |
| The certificate is weak | The certificate strength is `weak`. See [Certificates](certificates.md). |

## The access log

Stdout carries one JSON object per request, and nothing else. Status lines, limit lines, and errors go to stderr.

```
{"client_addr":"172.18.0.4","method":"GET","path":"/cart","service":"shop","status":404,"time":"2026-12-04T05:19:37Z","tls_cipher":"TLS_AES_256_GCM_SHA384","tls_group":"X25519MLKEM768","tls_version":"TLSv1.3"}
```

| Field | Meaning |
|---|---|
| `tls_group` | The negotiated group, in the spelling of the proxy. |
| `tls_version` | The TLS version, in the spelling of the proxy: `TLSv1.3`, or `tls1.3` on Caddy. |
| `tls_cipher` | The cipher suite. |
| `client_addr` | The client address. |
| `service` | The value of `PQTK_SERVICE`. |
| `time`, `method`, `path`, `status` | The request. Not present in `tcp` mode. |

The line never carries a query string or a header value. The request in the example was `/cart?id=7`.
[`schemas/access-log.v1.json`](../schemas/access-log.v1.json) is the JSON Schema of the line.

**Each proxy spells a group in its own way.** Map the value before you count:

| Group | nginx | HAProxy | Envoy | Caddy |
|---|---|---|---|---|
| `X25519MLKEM768` | `X25519MLKEM768` | `X25519MLKEM768` | `X25519MLKEM768` | `null` |
| `secp384r1` | `secp384r1` | `SECP384R1` | `P-384` | `null` |

nginx logs `prime256v1` for `secp256r1`. The alias table is in `profiles.toml`, in the `[groups]` table. The match ignores case.
`pqtk-caddy` cannot fill `tls_group`, because Caddy does not expose the negotiated group. Its line carries `"tls_group": null`.

## The backend hop

```mermaid
flowchart LR
    c["Client"] -- "Hop 1: TLS with the profile.<br/>The self-test proves it." --> p["Proxy image"]
    p -- "Hop 2: plain by default.<br/>The self-test does not test it." --> b["Backend"]
```

The image protects hop 1. Hop 2 is your decision:

| `PQTK_BACKEND_TLS` | Hop 2 | Use it when |
|---|---|---|
| `off` | Plain traffic | The hop is a private link: a shared network namespace, or a Unix socket. |
| `on` | TLS 1.3 with the hybrid groups. Accepts every certificate. | You need encryption. It does not stop an active attacker. |
| `verify` | TLS 1.3 with the hybrid groups. Checks the chain against `PQTK_BACKEND_CA`, and the name against the host of `PQTK_BACKEND`. | The backend is remote. |
| `local` | Classical TLS, and no check of the backend certificate | The backend has TLS only and no hybrid group, and it is at `127.0.0.1`, `::1`, or `localhost`: an old server on the same host, or another container of the same pod. The image stops for each other backend host. |

With `on` or `verify`, the proxy offers the first tier of the profile only. A backend with no hybrid group fails the connection; this hop has no classical fallback.
The startup self-test does not test this hop. Read the backend's own log, or run `pqtk-probe` against the backend.

## Reload

`pqtk-nginx` and `pqtk-haproxy` reload on `SIGHUP`:

```
docker kill -s HUP <container>
```

The proxy reads its config and the certificate files again. The image then runs the self-test again. If that self-test fails, the container stops.
`pqtk-caddy` and `pqtk-envoy` have no reload in this version. Restart the container.

## Certificates and ACME

Every image reads a certificate and key that you mount. The image does not get certificates, with one exception.

- **`pqtk-nginx` with an ACME sidecar.** `images/nginx/compose.acme.yaml` is an example with the ACME client lego. The sidecar gets a certificate and sends `SIGHUP` to `pqtk-nginx` after each new one.
- **`pqtk-caddy` with `PQTK_ACME=on`.** Caddy gets and renews its certificate itself. Set `PQTK_DOMAIN` and `PQTK_ACME_EMAIL`. Mount a volume at `/acme`, or each new container asks the CA for a new certificate. The [`pqtk-caddy` README](../images/caddy/README.md) has every ACME setting.

A certificate from a public CA is classical: a public CA cannot issue a PQ certificate. A classical certificate is the weakest part of a PQ connection. See [Certificates](certificates.md).

## Metrics

`PQTK_METRICS=on` opens port 9145 with plain HTTP. `GET /metrics` returns the Prometheus text format; every other path is refused.
The port has no TLS and no login. **Publish it on a private network only.**
`pqtk-nginx` gives four connection gauges only, because the official nginx image has no Prometheus module.

## Your own config file

Mount a full native config file and set `PQTK_CONFIG` to its path. The image then does not render a config.
It ignores `PQTK_BACKEND`, `PQTK_BACKEND_TLS`, `PQTK_MODE`, `PQTK_METRICS`, and `PQTK_FALLBACK_GROUPS`, and it says so.

The self-test still runs, against `PQTK_LISTEN` with `PQTK_PROFILE`. A config that fails the profile stops the container.
So you keep the proof also when you write the config yourself.

## How the image runs

- User: uid 101 and gid 101, in every image. The key file must be readable by that user.
- No root rights and no Linux capability. The tests run each image with `--cap-drop ALL`, `--security-opt no-new-privileges`, and a read-only root file system.
- The image writes below `/tmp` only. Give it a `tmpfs` there.
- TLS 1.0 and TLS 1.1 are off in every profile.
- Session tickets and session resumption follow the defaults of each proxy.
- The image has a shell, because the entrypoint is a shell script.

## Releases

<!-- TODO: add the registry paths, one `cosign verify` example, and a pull-based quick start when the first release exists. -->

- **Registries:** GHCR and Docker Hub. The same digest goes to both, and each copy is signed with cosign.
- **Evidence:** each release image has an SBOM and build provenance.
- **Limit:** the cosign signature and the provenance are classical signatures. An attacker who can attack the signature algorithm can forge them. A digest pin does not depend on them. See [Releases](release.md).
- **Tags:** `<proxy-version>-<tls-lib-version>-pqtk<n>`. Pin a tag or a digest. Do not use a `latest` tag in production.
- **Platforms:** `linux/amd64` and `linux/arm64`.
- **Updates:** a new upstream proxy or TLS library release starts a rebuild. A critical upstream security fix gives a new image within 48 hours.

### The FIPS variant

`pqtk-nginx` and `pqtk-haproxy` have a FIPS variant. Its tag has the suffix `-fips`.
Its startup line names the cryptographic module and says whether the module runs in FIPS mode.

**This image is not FIPS 140-3 validated.** It holds the OpenSSL FIPS Provider 3.5.9, built from the source of CMVP certificate 5586, and the provider runs in FIPS mode. The certificate does not list this environment (Debian 13, a container).
The variant makes no compliance claim.

- The settings, the profiles, and the group order equal the standard image. `X25519MLKEM768` is first.
- At each start, the image installs the module, runs its self-tests, and checks that the proxy refuses standalone `X25519`. If one step fails, the container stops before it listens.
- A group list with standalone `X25519` or `X448` stops the container.
- The module has no ChaCha20-Poly1305. A client that offers ChaCha20 cipher suites only cannot connect.

The README of each image has the full text: `images/nginx/README.md` and `images/haproxy/README.md`, "The FIPS variant".
