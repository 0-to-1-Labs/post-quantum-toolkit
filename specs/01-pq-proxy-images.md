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
- Certificate issuance. The image accepts certificates; it does not obtain them. The one exception is Caddy's built-in ACME client (`PQTK_ACME=on`).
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
| `pqtk-nginx` | Official `nginx` image, mainline and stable, pinned by digest | OpenSSL 3.5 (from Debian 13) | First image to build. No source rebuild. |
| `pqtk-haproxy` | Official `haproxy` image, 3.3 and LTS, pinned by digest | OpenSSL 3.5 (from Debian 13) | No source rebuild. The vendor-build claim is false. |
| `pqtk-caddy` | Official `caddy` image | Go `crypto/tls` | Supports `X25519MLKEM768` only. Cannot log the group. See "Per-proxy limits". |
| `pqtk-envoy` | Official `envoyproxy/envoy` image | BoringSSL | Config only. Supports `X25519MLKEM768` only. |

Each image is a thin layer on the official image: the entrypoint, the config templates, `profiles.toml`, and the `pqtk-probe` binary.
Rebuild a proxy from source only if a later decision selects a different TLS library (for example, AWS-LC for a FIPS variant).

### Per-proxy limits (tested 2026-12-02)

| Image | `compat` | `pq-required` | `cnsa` | Logs the group |
|---|---|---|---|---|
| `pqtk-nginx` | Full list | Full list | Yes | Yes |
| `pqtk-haproxy` | Full list | Full list | Yes | Yes, in upper case |
| `pqtk-caddy` | `X25519MLKEM768` + fallback | `X25519MLKEM768` only | No. The image exits non-zero. | No. Upstream gap. |
| `pqtk-envoy` | `X25519MLKEM768` + fallback | `X25519MLKEM768` only | No. The image exits non-zero. Envoy completes a handshake with `MLKEM1024` (tested 2026-12-04), but it cannot limit the TLS 1.3 cipher suites. | Yes, with BoringSSL names (`P-384`) |

Cipher policy (tested 2026-12-03): `pqtk-nginx` and `pqtk-haproxy` refuse AES-128 in TLS 1.3 and TLS 1.2.
`pqtk-caddy` and `pqtk-envoy` refuse AES-128 in TLS 1.2 only. In TLS 1.3 they accept `TLS_AES_128_GCM_SHA256`, and no setting changes that.
Their self-test runs with `--allow-aes128-tls13`, and their startup line and README state the limit. A user who needs the full cipher policy uses `pqtk-nginx` or `pqtk-haproxy`.

The OpenSSL-based images render the group list with the `/` tuple separator between the hybrid tier and the fallback tier.
Without it, a client that sends only a classical key share gets a classical handshake. See `00-context.md` section 4.2.1.

### Decisions (user, 2026-12-02)

- **Registry:** GHCR and Docker Hub. The same digest goes to both. Each copy is signed.
- **TLS library:** OpenSSL, from the official images, for `pqtk-nginx` and `pqtk-haproxy`.
- **FIPS:** a FIPS variant is in version 1. The design is in "FIPS variant" below (user decisions, 2026-12-04).
  The variant makes no compliance claim (`00-context.md` section 7, item 5). It names the module and its certificate number only when a primary source confirms them.
- **Names (user, 2026-12-04):** the project is Post Quantum Toolkit, and the prefix is `pqtk-` (`PQTK_` for variables). Before that date the prefix was `dk-`.
- **FIPS group rule:** the rule of 2026-12-03 (`SecP256r1MLKEM768` first, if `X25519MLKEM768` is not available in FIPS mode) is not needed. `X25519MLKEM768` is approved in FIPS mode (`00-context.md` section 4.7). The FIPS variant uses the same group order as the standard image (user decision, 2026-12-04).
- **ACME (2026-12-03):** `pqtk-nginx` does not include an ACME module. The docs show an ACME client as a sidecar. `pqtk-caddy` keeps its built-in ACME.
  (2026-12-04: `PQTK_ACME=on` turns it on. The default is the mounted certificate, as in every image. See IMG-R27.)
- **ACME client (2026-12-04):** the sidecar example uses lego (`goacme/lego`, version 5.8.2, tested). It has an official image, a deploy hook, and an `EC384` key type.
  The sidecar shares the PID namespace of `pqtk-nginx` and sends `SIGHUP` after each new certificate. It needs no Docker socket.

### Configuration interface

Environment variables, the same for every image:

| Variable | Default | Meaning |
|---|---|---|
| `PQTK_BACKEND` | required | Upstream address: `host:port`, or `unix:/absolute/path` for a Unix socket. A Unix socket takes `PQTK_BACKEND_TLS=off` only. |
| `PQTK_BACKEND_TLS` | `off` | `off`, `on`, or `verify`. Protects the proxy-to-backend hop. |
| `PQTK_BACKEND_CA` | `/etc/ssl/certs/ca-certificates.crt` | PEM file with the trust roots for `PQTK_BACKEND_TLS=verify`. |
| `PQTK_PROFILE` | `pq-required` | `pq-required`, `compat`, or `cnsa`. See `00-context.md` section 6. The default changed from `compat` on 2026-12-04 (IMG-R36). `compat` is an explicit choice: old clients then connect with no protection of the key exchange. |
| `PQTK_CERT`, `PQTK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | Certificate and key paths. |
| `PQTK_SECOND_CERT`, `PQTK_SECOND_KEY` | none | A second certificate for the same listener, for the move from a classical private PKI. One of the two keys must be ML-DSA and the other classical. |
| `PQTK_LISTEN` | `8443` | TLS listen port. |
| `PQTK_SELFTEST` | `on` | Run the startup self-test. |
| `PQTK_METRICS` | `off` | Expose Prometheus metrics on port 9145, path `/metrics`, plain HTTP. |
| `PQTK_MODE` | `http` | `http` or `tcp`. `tcp` ends TLS and passes the byte stream to the backend (IMG-R17). `pqtk-caddy` and `pqtk-envoy` refuse `tcp`. |
| `PQTK_SERVICE` | the container host name | The value of the `service` field in each access log line. |
| `PQTK_ACME` | `off` | `pqtk-caddy` only. `on` makes Caddy obtain and renew its certificate with ACME. See "ACME in `pqtk-caddy`". Every other image refuses `on`. |
| `PQTK_ACCESS_LOG_FILE` | not set | A file that gets a second copy of each access log line, for a log reader such as `pqtk-monitor`. `pqtk-nginx` and `pqtk-envoy` only. HAProxy cannot write a log file, and Caddy sends its access log to one target only (tested 2026-12-04: a second `log` directive takes the lines away from the first). `pqtk-haproxy` and `pqtk-caddy` refuse the variable. The image does not rotate the file. |
| `PQTK_CONFIG` | not set | Path of a full native config file that the user mounted. The image does not render a config. The self-test still runs (IMG-R26). |
| `PQTK_FALLBACK_GROUPS` | from profile | Override the classical fallback list. Groups separated by `:`. An empty value removes the fallback. The value cannot change the hybrid tier. |

A user can also mount a full native config file and name it in `PQTK_CONFIG`. The self-test still runs against it, on `PQTK_LISTEN`, with `PQTK_PROFILE`.
With `PQTK_CONFIG`, the image ignores the variables that only change the rendered config (`PQTK_BACKEND`, `PQTK_BACKEND_TLS`, `PQTK_MODE`, `PQTK_METRICS`, `PQTK_FALLBACK_GROUPS`), and it says so.

Every image runs as uid 101 and gid 101. The key file must be readable by that user. One rule for all images keeps one mount correct for all four.

One shell library, `images/_shared/pqtk-lib.sh`, holds the startup sequence for all images. Each image adds its template and four small functions (check, start, version, TLS library version).
A template line that begins with `@http `, `@tcp `, `@metrics `, `@btls `, `@bverify `, or `@bplain ` stays only when that feature is on.

### Startup sequence

1. Check the variables. Render the native config from the profile and the variables.
   The group list comes from `pqtk-probe profile` (PRB-R19), which reads `profiles.toml`. The entrypoint and the templates hold no group list.
   A variable value that goes into the config must match a small character set. A value that does not match stops the container.
2. Validate the config with the proxy's own check command.
3. Start the proxy.
4. Run `pqtk-probe check 127.0.0.1:$PQTK_LISTEN --profile $PQTK_PROFILE`.
5. If the check fails, print the reason, stop the proxy, and exit non-zero.
6. Print one line: the proxy version, the TLS library version, the profile, the negotiated group, and the cipher suite.
   `pqtk-caddy` names the Go version as its TLS library. `pqtk-envoy` prints `BoringSSL` with no version, because Envoy does not print one.
7. Print one line per active limit. Under `compat`: "limit: classical fallback is ON (secp384r1): these connections have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection." The line names the fallback list in use. On `pqtk-caddy` and `pqtk-envoy`: the AES-128 limit. For a certificate with `cert_strength: weak`: the key type and a pointer to the docs.

### ACME in `pqtk-caddy` (user decision, 2026-12-04)

`PQTK_ACME=on` turns on Caddy's built-in ACME client. The image then ignores `PQTK_CERT` and `PQTK_KEY`.

| Variable | Default | Meaning |
|---|---|---|
| `PQTK_DOMAIN` | required | The DNS name of the certificate. |
| `PQTK_ACME_EMAIL` | required | The contact address for the CA. |
| `PQTK_ACME_SERVER` | Let's Encrypt production | The ACME directory URL. |
| `PQTK_ACME_CA_ROOT` | not set | A PEM file with the trust root of the ACME server itself. For a private or test CA. |
| `PQTK_ACME_DIR` | `/acme` | Where Caddy keeps the account key and the certificates. Mount a volume here. The directory must be writable by uid 101. |
| `PQTK_ACME_HTTP_PORT` | `8080` | The port for the HTTP-01 challenge. The CA connects to port 80 of the domain, so map port 80 to this port. |
| `PQTK_ACME_WAIT` | `120` | Seconds that the self-test waits for the first certificate. |

The self-test runs with the domain as the server name. It waits until Caddy serves a certificate, up to `PQTK_ACME_WAIT` seconds. With no certificate after that time, the container exits non-zero.
Caddy renews the certificate by itself. No self-test runs after a renewal; a renewal does not change the group list.
Without a volume at `PQTK_ACME_DIR`, each new container asks the CA for a new certificate, and a public CA limits that rate. The image prints a limit line then. It refuses to start when the directory is not writable.
Before the first certificate, Caddy answers each handshake with an alert, and the probe reads that as a refusal. So with ACME the image tries a failed self-test again until `PQTK_ACME_WAIT` is over; a real policy failure takes that long to report.

### Reload

`SIGHUP` to the container reloads the proxy config and the certificate files, on `pqtk-nginx` (`nginx -s reload` behavior) and `pqtk-haproxy` (master-worker reload).
The image renders the config again from the same variables, so that `tls_cert_sig` follows a new certificate. The proxy's own check must accept the new config before the reload; if not, the old state stays. After the reload it runs the self-test again. If that self-test fails, the image stops the proxy and exits non-zero.
`pqtk-caddy` and `pqtk-envoy` have no reload in version 1: a `SIGHUP` prints one line and changes nothing. Restart the container.

### Metrics

`PQTK_METRICS=on` opens port 9145 with plain HTTP. `GET /metrics` returns the Prometheus text format; every other path is refused.
`pqtk-haproxy` uses the built-in Prometheus exporter. `pqtk-envoy` passes `/metrics` to the admin interface path `/stats/prometheus`; the admin interface itself listens on a Unix socket only. `pqtk-caddy` uses the `metrics` handler.
`pqtk-nginx` prints four connection gauges from the `stub_status` variables. The official nginx image has no Prometheus module; this is the limit.
The port has no TLS and no login. Publish it on a private network only. The README says so.

### Logging

Each access log line is JSON and includes `tls_version`, `tls_group`, `tls_cipher`, `client_addr`, and `service` (the value of `PQTK_SERVICE`, default: the container host name).
It also has `tls_cert_sig`: the signature algorithm of the server certificate, as `pqtk-probe cert` prints it (for example `ecdsa-with-SHA384` or `ML-DSA-65`). With one certificate, the entrypoint reads the certificate file at startup and at each reload and writes the value into the log format. The field is absent with `PQTK_ACME=on` and with `PQTK_CONFIG`.

**Two certificates on one listener (2026-12-05; IMG-R40 to IMG-R42; spec 08, Part 3).** `PQTK_SECOND_CERT` and `PQTK_SECOND_KEY` add a second certificate in each of the four images. The proxy selects by the signature algorithms of the client.
- The entrypoint reads the key class of each file with `pqtk-probe cert`. It stops unless one key is PQ and the other classical. The order of the two settings has no meaning: the entrypoint puts the PQ certificate first in each config.
- The self-test makes two more handshakes with `pqtk-probe tls --signature-class` (PRB-R24): a client with ML-DSA only must get the PQ certificate, and a client with classical algorithms only the classical one.
- A fixed value of `tls_cert_sig` is false with two certificates. The rule: the field is true for the connection, or it is absent.

| Image | How the image knows the certificate of a connection (T, 2026-12-05) | Field absent |
|---|---|---|
| `pqtk-nginx` | `$ssl_sigalg`, the signature scheme of the handshake, through a `map` | A failed handshake (stream mode) and a resumed session: nginx has no scheme for them. A second log format with no field writes those lines. |
| `pqtk-haproxy` | `ssl_f_serial`, the serial number of the served certificate. The entrypoint reads both serial numbers with `openssl x509`. | Never, in the tests. |
| `pqtk-envoy` | Envoy has no log value for it (UG-18). | Always, with two certificates. A `limit:` line says so. |
| `pqtk-caddy` | Caddy has no log placeholder for it (the placeholder names in the binary, 2026-12-05). | Always, with two certificates. A `limit:` line says so. |

- Config forms: nginx takes a second `ssl_certificate` pair. HAProxy takes two `default-crt` entries; with two `crt` entries a client with no server name gets the first one only. Envoy takes two entries in `tls_certificates`; with the classical one first, Envoy refuses a client that offers ML-DSA only (T). Caddy takes two `tls` directives in one site block; it gives the first one to a client that offers both kinds (T). So the PQ certificate is always first.
- Limit lines at startup: the listener has a classical certificate; for HAProxy and Envoy, a client that offers both kinds gets the classical one (UG-17); for Envoy, the log has no field.
- Not available with `PQTK_ACME=on` and with `PQTK_CONFIG`.
- Not tested: the FIPS variants with two certificates.
The field names are the same for every image. Spec 06 reads this format.
Stdout carries access log lines only. Status lines, limit lines, and errors go to stderr.
A line can also carry `time`, `method`, `path`, and `status`. It never carries a query string or a header value.
The value of `tls_group` is the proxy's own spelling (`secp384r1`, `SECP384R1`, `P-384`). `profiles.toml` holds the alias table. Readers map the value to the canonical name.
The value of `tls_version` is the proxy's own spelling also: `TLSv1.3` (nginx, HAProxy, Envoy) or `tls1.3` (Caddy). Readers map it. (Tested 2026-12-04.)
`schemas/access-log.v1.json` is the JSON Schema of the line. In `tcp` mode the line has no `method`, `path`, or `status`.
HAProxy writes its own process messages to the log target also (tested 2026-12-04: "Proxy pqtk_tls stopped" at each reload). The `pqtk-haproxy` entrypoint passes HAProxy's stdout through a filter: a line that does not start with `{` goes to stderr.
`pqtk-haproxy` writes a failed handshake and a malformed request to stderr as a text line. They are not access log objects. `pqtk-nginx`, `pqtk-caddy`, and `pqtk-envoy` do not log a failed handshake.
`pqtk-caddy` cannot fill `tls_group` until Caddy exposes the negotiated group. Its log line carries `"tls_group": null`.

### Backend hop

`PQTK_BACKEND_TLS=off` sends plain traffic to the backend. That is safe only on a private link, such as a shared network namespace.
The README states this limit. For a remote backend, the image offers the same hybrid groups to the backend when `PQTK_BACKEND_TLS` is `on` or `verify`.
The proxy offers the first tier of the profile only, and TLS 1.3 only. A backend with no group of that tier fails the connection; there is no classical fallback on this hop.
**Signature algorithms on the hop (2026-12-05, IMG-R39).** A backend can serve an ML-DSA certificate (spec 08). The proxy is then a TLS client that must offer an ML-DSA signature algorithm.
nginx, HAProxy, and Caddy offer one by default (T: each verifies an ML-DSA backend). Envoy 1.39.6 does not: its default offer is classical only and holds `rsa_pkcs1_sha1`, so an ML-DSA backend refuses it with "no suitable signature algorithm" (T).
`pqtk-envoy` therefore sets `signature_algorithms` on the hop from `profiles.toml` (`[servers.envoy]`, `backend_signature_algorithms`): the three ML-DSA algorithms first, then ECDSA and RSA with SHA-256 or more. The list has no SHA-1 algorithm.
A chain under an SLH-DSA root: nginx and HAProxy verify it; Caddy and Envoy do not, because Go and BoringSSL cannot verify an SLH-DSA signature (T). The README of each image says so.
`on` encrypts and accepts every certificate. It does not stop an active attacker. `verify` checks the chain against `PQTK_BACKEND_CA` and the name against the host part of `PQTK_BACKEND`.
The startup self-test does not test the backend hop. The proof is the backend's own log or a probe run against the backend.

### FIPS variant (2026-12-04)

The facts are in `00-context.md` section 4.7. The user decided on 2026-12-04: the module is the OpenSSL FIPS Provider 3.5.9 (certificate 5586); the base stays the official Debian 13 image; the variant exists for linux/amd64 and linux/arm64; the group order equals the standard image.

**What the variant is.** `pqtk-nginx` and `pqtk-haproxy` each have a second build target, `nginx-fips` and `haproxy-fips`, for each release line. The target is the standard image plus three things: the module file `fips.so`, an OpenSSL config file, and a marker file. The proxy binary, `libssl`, and `libcrypto` stay the files of the official image (IMG-R1).

**Build.** A build stage on a pinned Debian 13 image downloads `openssl-3.5.9.tar.gz`, the archive that the security policy names. It checks the SHA-256 against the pin in `images/Dockerfile`. The pin equals the checksum file of the OpenSSL release on GitHub (2026-12-04); the address in the security policy redirects to the same file. It runs the commands of the policy, section 11.1: `./Configure enable-fips` and `make`. The target copies `providers/fips.so` into the OpenSSL modules directory of the image. Nothing else of that build enters the image.
The module version does not follow Debian. It changes only when a new certificate exists; a person changes the pin.

**Start.** The entrypoint of a FIPS variant does these steps before the standard sequence:

1. Compare the SHA-256 of `fips.so` with the value that the build recorded in the marker file. Then run `openssl fipsinstall -pedantic` for the module. It runs the self-tests of the module and writes `fipsmodule.cnf`, with the integrity value of the module, to the run directory. The policy wants this step on each platform, so the image does it at each start, not at build time.
2. Set `OPENSSL_CONF` to the config file of the image. It loads the FIPS provider and the base provider, and sets `default_properties = fips=yes`. The default provider is not loaded. A value of `OPENSSL_CONF` from the user is replaced, and the entrypoint says so.
3. Check with `openssl list -providers` that the FIPS provider is active, that its version equals the marker file, and that the default provider is not active.
4. Canary: check a small proxy config with the group `secp384r1`, then the same config with the group `X25519`. The proxy must accept the first and refuse the second. This shows that the proxy process itself, not only the `openssl` command, runs with the module.
5. Refuse a group list that names a standalone group that the module does not allow (`X25519`, `X448`), with the reason. (The entrypoint does this check first.)

If one step fails, the container exits non-zero before it listens (fail closed).

**Status line.** `self-test PASS: nginx/1.31.10, OpenSSL 3.5.9, OpenSSL FIPS Provider 3.5.9 in FIPS mode, profile compat, group X25519MLKEM768, cipher …`. The provider version comes from `openssl list -providers`.

**The claim text.** The startup output prints it on each start, and the README holds it:

> limit: this image is not FIPS 140-3 validated. It holds the OpenSSL FIPS Provider 3.5.9, built from the source of CMVP certificate 5586, and the provider runs in FIPS mode. The certificate does not list this environment (Debian 13, a container).

No text says "FIPS compliant", "FIPS validated", or "FIPS certified" about the image.

**Limits to state in the README.**

- The self-test client is `pqtk-probe` (rustls with aws-lc-rs). It is not the FIPS module. It proves the negotiated group, not the validation state.
- The backend hop uses the same module. A backend that offers X25519 only fails.
- With `PQTK_CONFIG`, the user's config runs in FIPS mode also. A config that names a non-approved algorithm fails the config check.
- A fix in OpenSSL 3.5.10 or later does not reach the module. The module stays at the validated version.
- The module has no ChaCha20-Poly1305. A client that offers ChaCha20 cipher suites only cannot connect. The startup output says so.

**Tag.** `<proxy-version>-openssl<lib-version>-pqtk<n>-fips`. A release tag `images/<proxy>/v<n>` releases the standard lines and the FIPS lines of that proxy.

### Release (2026-12-04)

A Git tag `images/<proxy>/v<n>` starts the release of one proxy. `<n>` is a whole number that grows by one with each release of that proxy.
One release covers each release line of the proxy: `nginx` mainline and stable, `haproxy` 3.3 and LTS.

The image tag is `<proxy-version>-<tls-lib><tls-lib-version>-pqtk<n>`. The workflow reads both versions from the built image; no person types them.

| Image | Example tag | Note |
|---|---|---|
| `pqtk-nginx` | `1.31.10-openssl3.5.9-pqtk1` | |
| `pqtk-haproxy` | `3.3.19-openssl3.5.9-pqtk1` | |
| `pqtk-caddy` | `2.11.9-go1.26.1-pqtk1` | The TLS library is Go `crypto/tls`; the tag holds the Go version. |
| `pqtk-envoy` | `1.39.6-boringssl-pqtk1` | Envoy prints no BoringSSL version (tested 2026-12-04). The tag holds the name only. |

The order of the steps:

1. Each of two native runners (`linux/amd64`, `linux/arm64`) builds the image with provenance (`mode=max`) and an SBOM, and pushes it to GHCR by digest, with no tag.
2. The same runner pulls that digest and runs the profile matrix and the security tests against it. A failure stops the release. No tag exists yet, so no user can pull a failed image by name.
3. One job joins the two digests into one multi-platform image and gives it the tag.
4. `crane copy` copies the image to Docker Hub. The workflow compares the two digests and stops when they differ. It does not build again.
5. `cosign sign --recursive` signs the digest in each registry (keyless, with the GitHub OIDC identity of the workflow). `cosign attest` adds the SPDX SBOM of each platform. GitHub build provenance is attached in each registry.
6. The workflow verifies each signature and each attestation with the identity of the release workflow, then writes the GitHub release notes: the digest, the verify commands, and the test result.

A manual run (`workflow_dispatch`) is a rehearsal. It publishes to a test namespace only: `ghcr.io/<owner>/test/<image>` and `<namespace>/<image>-test` on Docker Hub. It makes no GitHub release.

The tool versions are pinned: each action by commit SHA, cosign 3.1.6 and crane 0.22.1 by the installer action.

**Limits of the signature (changed 2026-12-04).** Cosign 3.1.6 signs with ECDSA P-256 by default and offers ECDSA and RSA only (P: `doc/cosign_sign-blob.md` and `pkg/cosign/keys.go` at tag `v3.1.6`, read 2026-12-04). The signature of a release is classical.
Under `00-context.md` section 1.6, an attacker who can attack ECDSA can forge it. The same holds for each key behind a keyless signature today: the Fulcio CA chain (ECDSA P-384), the Rekor log key (ECDSA P-256; Ed25519 for Rekor v2), the timestamp authority (ECDSA P-384), the TUF root (ECDSA P-256), and the GitHub Actions identity token (RS256). All P, read 2026-12-04 from the Sigstore `root-signing` repository, the public deployment spec, and the GitHub token discovery document. GitHub artifact attestations use the same Sigstore instance with an ECDSA P-256 key (P: `sigstore-js`).
**What still holds:** a digest pin. A SHA-256 digest of an image or a file does not depend on a signature algorithm. A user who has the right digest has the right content. So the open problem is how a user gets the right digest.
The release notes and `docs/release.md` say all of this in plain words, with no "quantum computer" condition.

**Sigstore's PQ plan (P, read 2026-12-04).** Sigstore plans ML-DSA (FIPS 204) in a separate infrastructure stack with an ML-DSA-signed TUF root. Its blog of 2026-10-02 gives mid-2027 as the target for a production instance, and 2029 or 2030 for the end of the classical instance. It rejects hybrid signatures and has no plan for SLH-DSA.
Fulcio 1.10.1, the timestamp authority 2.2.0, and rekor-tiles 2.4.0 have experimental ML-DSA. No released cosign has a PQ option: the work is open in sigstore/cosign issue 5269 and pull request 5270 (opened 2026-11-30, behind `--experimental-*` flags). Notary Project has no PQ algorithm in its signature specification. No PQ plan for GitHub artifact attestations was found (U).
See `upstream-gaps.md`, UG-11. The project moves to the PQ instance when a released cosign and a production instance exist, and a rehearsal has verified a signature.

**The second channel for the digest (user decision, 2026-12-04).** The digest in the release notes and the cosign signature come from one GitHub workflow, and every signature is classical. The second channel has three parts:

1. **A hash-based signature from an offline key.** After the workflow ends, a maintainer checks the release on their own machine: pull each image by digest from GHCR and from Docker Hub, compare the digests, and run the published verify commands. Then the maintainer signs the file `DIGESTS` (one line per image tag and per binary archive: name, tag, `sha256:` digest) with an SLH-DSA key that never enters GitHub:
   `openssl pkeyutl -sign -in DIGESTS -inkey <key> -out DIGESTS.sig` (OpenSSL 3.5 or later; P: the `openssl-pkeyutl` manual at the 3.5 branch). The maintainer adds `DIGESTS` and `DIGESTS.sig` to the GitHub release and commits them under `releases/` in the repository.
   SLH-DSA needs hash functions only, so it does not rest on the lattice assumption or on a classical one. The parameter set is `SLH-DSA-SHA2-256s` (open question 6 holds the details that are still open). The public key is in the repository and in each README, and its SHA-256 fingerprint is on a second site that the user controls.
   A user verifies with `openssl pkeyutl -verify -in DIGESTS -pubin -inkey pqtk-release.pub -sigfile DIGESTS.sig`.
   The channel is independent in two ways: the key is not in the workflow, and a person compares the registries before the signature.
2. **Immutable releases and tags.** Turn on GitHub immutable releases for the repository (GA since 2025-10-28, P): the tag and the release files cannot change after the release. Turn on immutable tags for each Docker Hub repository (P for the feature; the plan tier is not verified). GHCR has no such setting (S); the digest pin covers it. These are platform rules, not cryptography.
3. **Tell users to pin by digest.** Every example in the docs uses `image@sha256:…`, not a tag, and names the `DIGESTS` file as the source.

Not used: an OpenSSH `ssh-mldsa44-ed25519` signature of a Git tag. The key type exists since OpenSSH 10.6 (P), but Git and GitHub support for it is not tested, and the tag exists before the build.
Rule 7 of `CLAUDE.md` ("Pin and sign") stays true in its text: the project pins by digest, signs with cosign, and adds the hash-based signature.

**Updates.** Renovate runs every 6 hours as a scheduled workflow (`renovate.yml`, `renovate.json`). One regex manager reads each file that holds an image pin, so a pin gets the same digest in `images/_shared/versions.env`, `images/Dockerfile`, and the Compose examples, in one pull request. Renovate also updates crates, Python packages, and actions. A person merges.
A pin on a moving tag (`nginx:mainline`, `haproxy:lts`, `caddy:2`) follows a new upstream release through its digest. For a tag with a version (`haproxy:3.3`, `envoyproxy/envoy:v1.39-latest`), Renovate also opens a pull request for a new release line.
Tested (T, 2026-12-04, Renovate 45.15.1, local dry run on a copy with a stale `caddy:2` digest): Renovate proposes the current digest for both files on one branch. On that date it also proposed HAProxy 3.5 and Envoy 1.40. The scheduled workflow in GitHub has not run; it needs a GitHub App that a person creates.

## Requirements

- **IMG-R1** Each image builds from unmodified upstream source or an official upstream image.
- **IMG-R2** Each image negotiates `X25519MLKEM768` with a client that offers it, under every profile except `cnsa`. (Proven for the four official images on 2026-12-02.)
- **IMG-R3** Under `pq-required`, the image refuses a client that offers only classical groups.
- **IMG-R4** The startup self-test runs by default and exits non-zero on failure.
- **IMG-R5** Each access log line records the negotiated group by name. Exception: `pqtk-caddy`, until the upstream gap in `upstream-gaps.md` (UG-1) closes. Its README states this limit.
- **IMG-R6** All images accept the same environment variables with the same meaning.
- **IMG-R7** The image runs as a non-root user (uid 101 in every image) and binds a port above 1024.
- **IMG-R8** The image supports `linux/amd64` and `linux/arm64`.
- **IMG-R9** Base images are pinned by digest. Source tarballs are verified by signature or checksum.
- **IMG-R10** Release images are signed with cosign and carry an SBOM and build provenance, in each registry (GHCR and Docker Hub).
- **IMG-R11** A scheduled job detects a new upstream proxy or TLS library release and opens a rebuild pull request within 24 hours.
- **IMG-R12** A critical upstream security fix produces a new image within 48 hours.
- **IMG-R13** The image supports a config reload without dropped connections, where the proxy supports it: `SIGHUP` on `pqtk-nginx` and `pqtk-haproxy`. The self-test runs again after the reload and fails closed.
- **IMG-R14** Each image ships a Compose example that puts it in front of a sample HTTP backend.
- **IMG-R15** The README states the limits from `00-context.md` section 7.
- **IMG-R16** Tags are `<proxy-version>-<tls-lib-version>-pqtk<n>`. No mutable `latest` tag for production use. The release workflow reads both versions from the built image (see Release).
- **IMG-R17** The image supports TCP pass-through with TLS termination (stream mode, `PQTK_MODE=tcp`) for non-HTTP backends, in `pqtk-nginx` and `pqtk-haproxy`. `pqtk-caddy` and `pqtk-envoy` refuse `PQTK_MODE=tcp` before they listen.
- **IMG-R18** Under `compat`, a client that offers a hybrid group and sends a key share for a classical group only still negotiates the hybrid group.
- **IMG-R19** An image that cannot apply the selected profile (for example, `cnsa` on `pqtk-caddy`) exits non-zero before it listens, and names the reason.
- **IMG-R20** A FIPS variant exists for `pqtk-nginx` and `pqtk-haproxy`, for linux/amd64 and linux/arm64. Its tag carries the suffix `-fips`. Its startup line names the module, the module version, and that the module runs in FIPS mode. It passes the same handshake tests as the standard image, with the same group order and one permitted difference: it refuses a client that offers ChaCha20-Poly1305 cipher suites only, because the module does not have that algorithm. (Changed 2026-12-04: the permitted difference for `SecP256r1MLKEM768` is gone; `X25519MLKEM768` is approved in FIPS mode. The ChaCha20 difference is new; T, the profile matrix.)
- **IMG-R21** The `pqtk-nginx` docs ship a Compose example with an ACME client sidecar that obtains a certificate and triggers a reload.
- **IMG-R22** Each image applies the profile's cipher list. `pqtk-nginx` and `pqtk-haproxy` refuse a client that offers only AES-128 suites, in TLS 1.3 and TLS 1.2. `pqtk-caddy` and `pqtk-envoy` refuse it in TLS 1.2 and state the TLS 1.3 limit at startup and in the README.
- **IMG-R23** The startup output names each active limit in plain words: classical fallback under `compat`, the AES-128 limit, and a weak certificate. The fallback line says that the fallback connections, and every TLS 1.2 connection, have no protection against an attack on classical key exchange. It does not tie the risk to a quantum computer. (Changed 2026-12-04.)
- **IMG-R24** Each line on stdout is one JSON access log object. The image writes status lines and errors to stderr.
- **IMG-R25** `PQTK_FALLBACK_GROUPS` changes the fallback tier only. The image exits non-zero before it listens when the value names a group that is not a known classical group, or a group that the proxy does not support.
- **IMG-R27** `pqtk-caddy` with `PQTK_ACME=on` obtains its certificate with ACME. The self-test waits for the first certificate and then runs as in every other mode. The other images exit non-zero before they listen when `PQTK_ACME` is `on`.
- **IMG-R28** Each image accepts a Unix socket backend (`PQTK_BACKEND=unix:/path`) in `http` mode, and in `tcp` mode where the image has one. It exits non-zero before it listens when `PQTK_BACKEND_TLS` is not `off` with a Unix socket.
- **IMG-R26** With `PQTK_CONFIG`, the image starts the proxy with the user's native config file and runs the same self-test. A config that fails the profile stops the container with a non-zero exit code.
- **IMG-R29** The release workflow runs the profile matrix against the pushed digest of each platform before that digest gets a tag. A failed test stops the release.
- **IMG-R30** The release workflow stops when the digest of a tag differs between GHCR and Docker Hub.
- **IMG-R31** A manual run of the release workflow publishes to a test namespace only and makes no GitHub release.
- **IMG-R32** The FIPS variant builds its module from the source archive that the security policy of the certificate names. The build checks the SHA-256 of the archive against a pin. The variant changes no file of the standard image.
- **IMG-R33** At each start, the FIPS variant runs the install step of the module (integrity check and self-tests) and the canary check. If one fails, the container exits non-zero before it listens, and names the reason.
- **IMG-R34** The FIPS variant refuses a client that offers standalone `X25519` only, in TLS 1.3 and TLS 1.2. It refuses to start when a group list names `X25519` or `X448`, and names the reason.
- **IMG-R35** The startup output and the README of the FIPS variant state that the image is not FIPS 140-3 validated, and name the certificate. No text claims compliance or validation for the image.
- **IMG-R36** The default profile of every image is `pq-required`. An image applies `compat` only when the user sets `PQTK_PROFILE=compat`. Each Compose example and each README quick start uses the default, and names `compat` as a choice with its limit.
- **IMG-R37** (New 2026-12-04.) Each release has a file `DIGESTS` and an SLH-DSA signature of it, made with a key that is not in GitHub, after a person compared the digests of both registries. A documented `openssl` command verifies it.
- **IMG-R38** (New 2026-12-04.) The release notes and `docs/release.md` state that the cosign signature and the provenance are classical signatures that an attacker on classical signatures can forge, and that the digest pin does not depend on them. Every image example in the docs pins by digest.
- **IMG-R39** (New 2026-12-05.) With `PQTK_BACKEND_TLS=verify`, each image completes the hop to a backend that serves an ML-DSA certificate chain. `pqtk-envoy` offers the signature algorithm list of `profiles.toml` on the hop; the list holds the ML-DSA algorithms and no SHA-1 algorithm. A test per image proves the hop with the access log of the backend.
- **IMG-R40** (New 2026-12-05.) With `PQTK_SECOND_CERT` and `PQTK_SECOND_KEY`, each image serves two certificates on one listener. A client that offers ML-DSA signature algorithms only gets the certificate with the ML-DSA key, and a client that offers classical algorithms only gets the other one. The self-test proves both with a handshake each, and the container stops when one fails.
- **IMG-R41** (New 2026-12-05.) With two certificates, the log field `tls_cert_sig` of a connection names the certificate that the connection got, or the line has no such field. No line holds the value of the other certificate.
- **IMG-R42** (New 2026-12-05.) The container stops with a reason when the two certificates have keys of one class, when one of the two settings is missing, when a file cannot be read, and when the setting cannot work (`PQTK_ACME=on`, `PQTK_CONFIG`).
- **IMG-R43** (New 2026-12-06, user decision.) In the http mode, each image offers HTTP/2 and HTTP/1.1 by ALPN. The backend hop stays HTTP/1.1. A test shows `h2` and `http/1.1` with a real handshake on each image, and the access log line of a request of each protocol.
- **IMG-R44** (New 2026-12-06, user decision.) `PQTK_ALPN` is a list of ALPN protocol names with commas, for the tcp mode of `pqtk-nginx` and `pqtk-haproxy`. The server then names one of them for a client that offers it. A client that offers no ALPN protocol connects as before. The container stops with a reason when `PQTK_ALPN` is set in the http mode, or when the value is not a list of names.
- **IMG-R45** (New 2026-12-06, user decision.) `PQTK_BACKEND_TLS=local` makes the backend hop with classical TLS (TLS 1.2 or 1.3, the default groups of the TLS library) and no certificate check. The container stops unless the backend host is `127.0.0.1`, `::1`, or `localhost`. A `limit:` line says it at each start. `on` and `verify` stay as they are: a hybrid group only. A test shows it on each image with a backend that has classical groups only.

## Security requirements

- No shell in the final image where the proxy allows it. If the entrypoint needs a shell, use a minimal one and state it.
- No secrets in image layers or logs.
- TLS 1.0 and 1.1 are off in every profile.
- Session tickets and resumption follow upstream defaults; document the choice.
- Run `crypto-change-review` for every change to a rendered config.

## Validation

- A CI matrix builds each image and runs:
  1. `pqtk-probe check` under each profile.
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

1. Answered on 2026-12-04 and moved into Design: the sidecar example uses lego.
2. Answered on 2026-12-04 (user) and moved into Design, "FIPS variant": the OpenSSL FIPS Provider 3.5.9.
3. Does nginx apply `ssl_ecdh_curve` from a non-default `server` block that shares a listen socket? Not verified. The image uses one `server` block, so the image is not affected. Spec 02 is.
4. Answered on 2026-12-04 (user): the Unix socket backend is in version 1 (IMG-R28).
5. Answered on 2026-12-04 (user): `pqtk-caddy` has an ACME mode (IMG-R27).
6. Answered 2026-12-06 (user), built: IMG-R43 (HTTP/2 in the http mode) and IMG-R44 (`PQTK_ALPN` in the tcp mode). Facts (T, 2026-12-06): nginx `http2 on`, HAProxy `alpn h2,http/1.1` on the `bind` line, Envoy `alpn_protocols`, nginx stream `ssl_alpn`; Caddy had HTTP/2 before. For a client that offers only protocols that the server does not have, nginx ends the handshake with the alert "no application protocol", and HAProxy completes it and names no protocol. The images do not proxy gRPC to a gRPC backend: the backend hop is HTTP/1.1. Found 2026-12-06 with the client matrix of spec 05 (T): the http mode of `pqtk-nginx`, `pqtk-haproxy`, and `pqtk-envoy` offers HTTP/1.1 only, so a gRPC client cannot connect; the tcp mode names no ALPN protocol, so `libpq` with `sslnegotiation=direct` closes the connection after the handshake.
6. The second channel for the release digest: answered on 2026-12-04 (user) and moved into Design: an offline SLH-DSA key, plus immutable releases and tags. The user makes and holds the key, and publishes the fingerprint of the public key on a website of the organization that is not on GitHub (user decision, 2026-12-04). The parameter set is `SLH-DSA-SHA2-256s`. Not done yet: the key, the file `pqtk-release.pub` in the repository, and the address of that website in the docs. The sign and verify commands are tested with OpenSSL 3.5.9 (T, 2026-12-04; `tests/e2e/test_release_digests.py`): a signature has 29,792 bytes, and a changed file fails the check.

## Facts to verify

`00-context.md` section 10, items 1 to 6, are done for the current official images. Still open:

- The linux/amd64 images. All tests ran on linux/arm64.
- Envoy with `MLKEM1024`: done (T, 2026-12-04). Envoy 1.39.6 negotiates `MLKEM1024` and rejects the name `SecP384r1MLKEM1024` at config load.
- TLS 1.2 session resumption: the logged group is not tested. (A resumed TLS 1.3 session logs the group in nginx, HAProxy, and Envoy; tested 2026-12-02.)
