# 01 — Verified PQ proxy images

Prefix: `IMG`. Language: Dockerfile, shell, Rust (probe). Phase: 1. Depends on: spec 11.

## Problem

A team wants PQ key exchange in front of an existing workload with no code change.
The upstream proxies support it, but only when built with the right TLS library and settings.
Most distro packages do not qualify. Most teams cannot tell whether their proxy negotiates a hybrid group.

## Users

- A startup engineer who runs Docker Compose or one VM.
- An enterprise platform team that needs a standard, auditable TLS front end.

## Goals

- One container per proxy that terminates TLS with a hybrid group and forwards to a backend.
- Zero application code changes.
- Proof at startup, and on every connection, of what was negotiated.

## Non-goals

- A fork or patch of any proxy.
- A general proxy distribution with every module.
- Certificate issuance. The image accepts certificates; it does not obtain them (except Caddy's built-in ACME).
- PQ certificates on the public web. See `00-context.md` section 7.

## Existing work

- Official `nginx`, `haproxy`, `caddy`, and `envoyproxy/envoy` images. Tested on 2026-12-02: all four can negotiate `X25519MLKEM768` unmodified.
  nginx, HAProxy, and Caddy do it by default. Envoy needs an explicit `ecdh_curves` list. See `00-context.md` section 4.2.
- HAProxy and nginx vendor packages, some commercial.
- Open Quantum Safe demo images. They are research grade and use liboqs.

The gap is not the build. The official images are PQ-capable. The gap is policy and proof:
no image set pins a tested version, applies a profile, enforces hybrid preference, refuses classical clients on request, and proves the result at startup.

## Design

### Images

| Image | Base | TLS library | Notes |
|---|---|---|---|
| `dk-nginx` | Official `nginx` image, mainline and stable, pinned by digest | OpenSSL 3.5 (from Debian 13) | First image to build. No source rebuild. |
| `dk-haproxy` | Official `haproxy` image, 3.3 and LTS, pinned by digest | OpenSSL 3.5 (from Debian 13) | No source rebuild. The vendor-build claim is false. |
| `dk-caddy` | Official `caddy` image | Go `crypto/tls` | Supports `X25519MLKEM768` only. Cannot log the group. See "Per-proxy limits". |
| `dk-envoy` | Official `envoyproxy/envoy` image | BoringSSL | Config only. Supports `X25519MLKEM768` only. |

Each image is a thin layer on the official image: the entrypoint, the config templates, `profiles.toml`, and the `dk-probe` binary.
Rebuild a proxy from source only if a later decision selects a different TLS library (for example, AWS-LC for a FIPS variant).

### Per-proxy limits (tested 2026-12-02)

| Image | `compat` | `pq-required` | `cnsa` | Logs the group |
|---|---|---|---|---|
| `dk-nginx` | Full list | Full list | Yes | Yes |
| `dk-haproxy` | Full list | Full list | Yes | Yes, in upper case |
| `dk-caddy` | `X25519MLKEM768` + fallback | `X25519MLKEM768` only | No. The image exits non-zero. | No. Upstream gap. |
| `dk-envoy` | `X25519MLKEM768` + fallback | `X25519MLKEM768` only | No in version 1. The image exits non-zero. | Yes, with BoringSSL names (`P-384`) |

Cipher policy (tested 2026-12-03): `dk-nginx` and `dk-haproxy` refuse AES-128 in TLS 1.3 and TLS 1.2.
`dk-caddy` and `dk-envoy` refuse AES-128 in TLS 1.2 only. In TLS 1.3 they accept `TLS_AES_128_GCM_SHA256`, and no setting changes that.
Their self-test runs with `--allow-aes128-tls13`, and their startup line and README state the limit. A user who needs the full cipher policy uses `dk-nginx` or `dk-haproxy`.

The OpenSSL-based images render the group list with the `/` tuple separator between the hybrid tier and the fallback tier.
Without it, a client that sends only a classical key share gets a classical handshake. See `00-context.md` section 4.2.1.

### Decisions (user, 2026-12-02)

- **Registry:** GHCR and Docker Hub. The same digest goes to both. Each copy is signed.
- **TLS library:** OpenSSL, from the official images, for `dk-nginx` and `dk-haproxy`.
- **FIPS:** a FIPS variant is in version 1. It is the last work item, and it starts with a fact check (open question 2).
  The variant makes no compliance claim (`00-context.md` section 7, item 5). It names the module and its certificate number only when a primary source confirms them.
- **Names:** `dk-` stays as a placeholder. One rename task runs before the first public release.
- **FIPS group rule (2026-12-03):** if `X25519MLKEM768` is not available in FIPS mode, the FIPS variant puts `SecP256r1MLKEM768` first. IMG-R2 does not apply to the FIPS variant in that case; IMG-R20 states its own rule.
- **ACME (2026-12-03):** `dk-nginx` does not include an ACME module. The docs show an ACME client as a sidecar. `dk-caddy` keeps its built-in ACME.

### Configuration interface

Environment variables, the same for every image:

| Variable | Default | Meaning |
|---|---|---|
| `DK_BACKEND` | required | Upstream address, `host:port` or `unix:/path`. |
| `DK_BACKEND_TLS` | `off` | `off`, `on`, or `verify`. Protects the proxy-to-backend hop. |
| `DK_PROFILE` | `compat` | `compat`, `pq-required`, or `cnsa`. See `00-context.md` section 6. |
| `DK_CERT`, `DK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | Certificate and key paths. |
| `DK_LISTEN` | `8443` | TLS listen port. |
| `DK_SELFTEST` | `on` | Run the startup self-test. |
| `DK_METRICS` | `off` | Expose Prometheus metrics on port 9145. |
| `DK_FALLBACK_GROUPS` | from profile | Override the classical fallback list. Groups separated by `:`. An empty value removes the fallback. The value cannot change the hybrid tier. |

A user can also mount a full native config file. The self-test still runs against it.

### Startup sequence

1. Check the variables. Render the native config from the profile and the variables.
   The group list comes from `dk-probe profile` (PRB-R19), which reads `profiles.toml`. The entrypoint and the templates hold no group list.
   A variable value that goes into the config must match a small character set. A value that does not match stops the container.
2. Validate the config with the proxy's own check command.
3. Start the proxy.
4. Run `dk-probe check 127.0.0.1:$DK_LISTEN --profile $DK_PROFILE`.
5. If the check fails, print the reason, stop the proxy, and exit non-zero.
6. Print one line: the proxy version, the TLS library version, the profile, the negotiated group, and the cipher suite.
7. Print one line per active limit. Under `compat`: "classical fallback is ON: old clients connect with no PQ protection". On `dk-caddy` and `dk-envoy`: the AES-128 limit. For a certificate with `cert_strength: weak`: the key type and a pointer to the docs.

### Logging

Each access log line is JSON and includes `tls_version`, `tls_group`, `tls_cipher`, `client_addr`, and `service` (the value of `DK_SERVICE`, default: the container host name).
The field names are the same for every image. Spec 06 reads this format.
Stdout carries access log lines only. Status lines, limit lines, and errors go to stderr.
A line can also carry `time`, `method`, `path`, and `status`. It never carries a query string or a header value.
The value of `tls_group` is the proxy's own spelling (`secp384r1`, `SECP384R1`, `P-384`). `profiles.toml` holds the alias table. Readers map the value to the canonical name.
`dk-caddy` cannot fill `tls_group` until Caddy exposes the negotiated group. Its log line carries `"tls_group": null`.

### Backend hop

`DK_BACKEND_TLS=off` sends plain traffic to the backend. That is safe only on a private link, such as a shared network namespace.
The README states this limit. For a remote backend, the image offers the same hybrid groups to the backend when `DK_BACKEND_TLS` is `on` or `verify`.

## Requirements

- **IMG-R1** Each image builds from unmodified upstream source or an official upstream image.
- **IMG-R2** Each image negotiates `X25519MLKEM768` with a client that offers it, under every profile except `cnsa`. (Proven for the four official images on 2026-12-02.)
- **IMG-R3** Under `pq-required`, the image refuses a client that offers only classical groups.
- **IMG-R4** The startup self-test runs by default and exits non-zero on failure.
- **IMG-R5** Each access log line records the negotiated group by name. Exception: `dk-caddy`, until the upstream gap in `upstream-gaps.md` (UG-1) closes. Its README states this limit.
- **IMG-R6** All images accept the same environment variables with the same meaning.
- **IMG-R7** The image runs as a non-root user and binds a port above 1024.
- **IMG-R8** The image supports `linux/amd64` and `linux/arm64`.
- **IMG-R9** Base images are pinned by digest. Source tarballs are verified by signature or checksum.
- **IMG-R10** Release images are signed with cosign and carry an SBOM and build provenance, in each registry (GHCR and Docker Hub).
- **IMG-R11** A scheduled job detects a new upstream proxy or TLS library release and opens a rebuild pull request within 24 hours.
- **IMG-R12** A critical upstream security fix produces a new image within 48 hours.
- **IMG-R13** The image supports a config reload without dropped connections, where the proxy supports it.
- **IMG-R14** Each image ships a Compose example that puts it in front of a sample HTTP backend.
- **IMG-R15** The README states the limits from `00-context.md` section 7.
- **IMG-R16** Tags are `<proxy-version>-<tls-lib-version>-dk<n>`. No mutable `latest` tag for production use.
- **IMG-R17** The image supports TCP pass-through with TLS termination (stream mode) for non-HTTP backends, at least in nginx and HAProxy.
- **IMG-R18** Under `compat`, a client that offers a hybrid group and sends a key share for a classical group only still negotiates the hybrid group.
- **IMG-R19** An image that cannot apply the selected profile (for example, `cnsa` on `dk-caddy`) exits non-zero before it listens, and names the reason.
- **IMG-R20** A FIPS variant exists for `dk-nginx` and `dk-haproxy`. Its tag carries the suffix `-fips`. Its startup line names the module and whether the module runs in FIPS mode. It passes the same handshake tests as the standard image, with one permitted difference: where the module cannot offer `X25519MLKEM768` in FIPS mode, the variant negotiates `SecP256r1MLKEM768` with a client that offers it.
- **IMG-R21** The `dk-nginx` docs ship a Compose example with an ACME client sidecar that obtains a certificate and triggers a reload.
- **IMG-R22** Each image applies the profile's cipher list. `dk-nginx` and `dk-haproxy` refuse a client that offers only AES-128 suites, in TLS 1.3 and TLS 1.2. `dk-caddy` and `dk-envoy` refuse it in TLS 1.2 and state the TLS 1.3 limit at startup and in the README.
- **IMG-R23** The startup output names each active limit in plain words: classical fallback under `compat`, the AES-128 limit, and a weak certificate.
- **IMG-R24** Each line on stdout is one JSON access log object. The image writes status lines and errors to stderr.
- **IMG-R25** `DK_FALLBACK_GROUPS` changes the fallback tier only. The image exits non-zero before it listens when the value names a group that is not a known classical group.

## Security requirements

- No shell in the final image where the proxy allows it. If the entrypoint needs a shell, use a minimal one and state it.
- No secrets in image layers or logs.
- TLS 1.0 and 1.1 are off in every profile.
- Session tickets and resumption follow upstream defaults; document the choice.
- Run `crypto-change-review` for every change to a rendered config.

## Validation

- A CI matrix builds each image and runs:
  1. `dk-probe check` under each profile.
  2. `openssl s_client` from OpenSSL 3.5 as an independent check.
  3. A classical-only client against `pq-required`; expect a handshake failure.
  5. A client with `-groups secp384r1:X25519MLKEM768` against `compat`; expect `X25519MLKEM768` (IMG-R18).
  4. A request through the proxy to the sample backend; expect HTTP 200.
- Spec 05 runs real browsers against the images.
- A load test compares handshake rate with and without hybrid groups. Publish the numbers.

## Upstream plan

- If official images lack a PQ-capable library, open an issue upstream with the evidence.
- If a proxy cannot log the negotiated group by name, send a patch.

## Open questions

Answered on 2026-12-02 and moved into Design: the HAProxy source-build question (yes, it offers hybrid groups) and the log-name question (names, with three spellings; Caddy logs nothing).

1. Which ACME client does the sidecar example use? Choose one that has a pinned official image and a reload hook. Not researched.
2. Which FIPS module does the FIPS variant use: the OpenSSL 3.5 FIPS provider or AWS-LC FIPS? It depends on which one has a validation certificate that covers ML-KEM. Not verified. This blocks IMG-R20.
3. Does nginx apply `ssl_ecdh_curve` from a non-default `server` block that shares a listen socket? Not verified. The image uses one `server` block, so the image is not affected. Spec 02 is.

## Facts to verify

`00-context.md` section 10, items 1 to 6, are done for the current official images. Still open:

- The linux/amd64 images. All tests ran on linux/arm64.
- Envoy with `MLKEM1024` and with a `cnsa` list.
- TLS 1.2 session resumption: the logged group is not tested. (A resumed TLS 1.3 session logs the group in nginx, HAProxy, and Envoy; tested 2026-12-02.)
