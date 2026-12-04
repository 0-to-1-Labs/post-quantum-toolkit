# M3 report: the images, complete

Date: 2026-12-04. Branch: `m1-thin-path`. All M3 tasks (M3.1 to M3.17) are built and tested.

## 1. Result

| Check | Result |
|---|---|
| Rust tests (`cargo test`) | 114 pass |
| Python tests (`pytest`: unit, e2e, crosscheck) | 676 pass, 65 skip (a skip is a matrix row that does not apply to that image) |
| Lint: `cargo fmt`, `cargo clippy -D warnings`, `ruff`, `mypy --strict`, `shellcheck`, `hadolint` | pass |
| CI | See section 8. |

The local runs are on linux/arm64 (Colima). The linux/amd64 proof for the three new images is the CI run.

## 2. Demo, run by me

`pqtk-haproxy` under `cnsa`:

```
pqtk-haproxy: self-test PASS: HAProxy 3.3.19-0cd243e, OpenSSL 3.5.9, profile cnsa, group MLKEM1024, cipher TLS_AES_256_GCM_SHA384

$ pqtk-probe check proxy:8443 --profile cnsa --cross-check
PASS: proxy:8443 against the profile cnsa
mode: profile-groups
negotiated_group: MLKEM1024
cipher_suite: TLS_AES_256_GCM_SHA384
cert_strength: interim
mode: classical-only
alert: HandshakeFailure
mode: outside-profile
alert: HandshakeFailure
mode: aes128-tls13
alert: HandshakeFailure
mode: outside-ciphers
alert: HandshakeFailure
exit code: 0
```

(The output is shortened: lines with no value are removed, and the cross-check lines are not shown. The matrix test reads them: OpenSSL negotiates `SecP384r1MLKEM1024` with a client that offers only that group.)

`pqtk-envoy` under `compat`, with `PQTK_SERVICE=shop`, and one request to `/cart?id=7`:

```
pqtk-envoy: self-test PASS: Envoy 1.39.6, BoringSSL, profile compat, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
pqtk-envoy: limit: classical fallback is ON (secp384r1): old clients connect with no PQ protection
pqtk-envoy: limit: pqtk-envoy accepts TLS_AES_128_GCM_SHA256 in TLS 1.3, and no setting changes that. For the full cipher policy, use pqtk-nginx or pqtk-haproxy.
{"client_addr":"172.18.0.4","method":"GET","path":"/cart","service":"shop","status":404,"time":"2026-12-04T05:19:37Z","tls_cipher":"TLS_AES_256_GCM_SHA384","tls_group":"X25519MLKEM768","tls_version":"TLSv1.3"}
```

The log line has no query string. `pqtk-caddy` under `cnsa` stops before it listens:

```
pqtk-probe: refused: the server caddy cannot limit the TLS 1.3 cipher suites, and the profile cnsa permits no AES-128 suite
pqtk-caddy: ERROR: cannot make the group list for the profile 'cnsa' on pqtk-caddy (see the line above)
exit code: 1
```

## 3. Tasks and proof

All tests are in `tests/e2e/` unless the row names another place. "Four images" means `pqtk-nginx`, `pqtk-haproxy`, `pqtk-caddy`, `pqtk-envoy`.

| Task | Requirement | Test that proves it | Result |
|---|---|---|---|
| M3.1 Shared entrypoint, all variables, refusal | IMG-R6, IMG-R19 | `test_image_settings.py`: 21 bad settings on four images, each stops before the port opens. `cnsa` on `pqtk-caddy` and `pqtk-envoy` exits with code 1 (`test_image_matrix.py`). | pass |
| M3.2 `pqtk-nginx`, three profiles, mainline and stable | IMG-R2, IMG-R3 | Profile matrix on nginx 1.31.10 and 1.30.8 | pass |
| M3.3 `pqtk-haproxy` on 3.3 and LTS | IMG-R1 to R7, R18 | Profile matrix on HAProxy 3.3.19 and 3.4.9. The log value `SECP384R1` maps to `secp384r1`. | pass |
| M3.4 `pqtk-envoy` | IMG-R1 to R7, R19 | Profile matrix for `compat` and `pq-required`. A template with no `ecdh_curves` stops the container. `MLKEM1024` handshake tested by hand. | pass |
| M3.5 `pqtk-caddy` | IMG-R1 to R4, R6, R7 | Profile matrix. The log line has `"tls_group": null`. | pass |
| M3.6 Backend hop | Design | `test_image_features.py`: the TLS backend (a `pqtk-nginx`) logs `X25519MLKEM768` for the proxy's connection, with `on` and `verify`. `verify` fails for an unknown CA and for a wrong name. A classical-only backend fails. Four images. | pass |
| M3.7 User's native config | IMG-R26 (new) | A good native config passes. A classical-only native config stops the container. Four images. | pass |
| M3.8 Both architectures | IMG-R8 | The e2e CI job runs the whole suite on arm64 and x86_64 runners. See section 8. | see section 8 |
| M3.9 Reload | IMG-R13 | 500 requests during three `SIGHUP` signals: zero errors, on `pqtk-nginx` and `pqtk-haproxy`. The served certificate changes. A broken key is refused and the old state stays. | pass |
| M3.10 Stream mode | IMG-R17 | A non-HTTP backend's bytes pass; the log line has the group. Also with the TLS backend hop. `pqtk-nginx` and `pqtk-haproxy`. | pass |
| M3.11 Metrics | Design | Port 9145 is closed by default. With `PQTK_METRICS=on`, `/metrics` gives the Prometheus format and every other path gives 404. Four images. | pass |
| M3.12 READMEs, Compose examples | IMG-R14, IMG-R15 | `tests/unit/test_readmes.py`: each README has each limit sentence. `test_compose_example.py` runs each of the four examples. | pass |
| M3.13 Security checks | Security reqs | An OpenSSL 1.1.1 client fails with TLS 1.0 and TLS 1.1 on every matrix cell; the same client succeeds against a control server. `test_image_security.py`: each image adds six known files and no key; each runs with no capability and a read-only root. | pass |
| M3.14 Load test | Validation | `tools/loadtest.py` wrote `docs/handshake-rate.md`. Not a gate. | done |
| M3.15 ACME sidecar | IMG-R21 | `test_acme_example.py` with Pebble: lego gets a certificate, `pqtk-nginx` passes `check --verify-cert`, a renewal reloads it with the new certificate. | pass |
| M3.16 Cipher policy in every image | IMG-R22 | Matrix rows for AES-128 in TLS 1.3 and TLS 1.2. Without `--allow-aes128-tls13`, `check` fails `pqtk-caddy` and `pqtk-envoy`. | pass |
| M3.17 Limit lines, `service` field | IMG-R23 | `compat` prints the fallback line; the others do not. An RSA 2048 certificate prints the weak line. Each stdout line matches `schemas/access-log.v1.json`. | pass |

The pqcscan cross-check (`tests/crosscheck`) now runs on all four images: pqcscan and the probe agree.

## 4. `crypto-change-review`

I ran the checklist on the whole change. Three items need your eyes; the others pass.

- **Hybrid first (section 2 of the checklist).** `cnsa` puts pure `MLKEM1024` before the hybrid group. This is your decision of 2026-12-04, and the CNSA 2.0 TLS draft requires it. `compat` and `pq-required` keep hybrid groups first.
- **Private key copy (section 5).** The ACME sidecar copies the certificate key from its own volume to the `certs` volume, with mode 0400 and owner uid 101. The proxy must read the key, so one copy is necessary. The key never goes to a log or the network.
- **A reload can stop the container (section 7).** After `SIGHUP`, a failed self-test stops the proxy. That is fail closed (rule 5), and it can turn a bad certificate into an outage. The image refuses a certificate that the proxy cannot load before it reloads; a test proves that.

The rest:

- **No new cryptography.** Config files only. No proxy and no TLS library is patched; a test compares the binaries with the official images.
- **Policy.** The templates hold no group list and no cipher list. TLS 1.0 and 1.1 are off (tested). The backend hop is TLS 1.3 only.
- **Proof.** Two independent clients for each group assertion. Five kinds of test break a config on purpose (no hybrid group, no tier separator, no cipher setting, no Envoy group list, a classical native config); each stops the container with exit code 1.
- **Facts.** Each new fact is in `specs/00-context.md` section 4.2.5 with a date.
- **Supply chain.** Five new pinned images (three bases, lego, Pebble) and one test client image. No new Rust or Python dependency.
- **Claims.** A unit test checks each README for the seven known limits and for the proxy's own limits.

## 5. Spec changes

| ID | Change |
|---|---|
| **IMG-R26** (new) | With `PQTK_CONFIG`, the image starts the user's native config and runs the same self-test. |
| **IMG-R13** (changed) | Reload is `SIGHUP`, on `pqtk-nginx` and `pqtk-haproxy`. The self-test runs again and fails closed. |
| **IMG-R17** (changed) | Stream mode is `PQTK_MODE=tcp`. `pqtk-caddy` and `pqtk-envoy` refuse it. |
| **IMG-R25** (changed) | Also refuses a fallback group that the proxy does not support. |
| IMG-R7 | Every image runs as uid 101. |
| **PRB-R19** (changed) | `pqtk-probe profile` has `--server`, `--first-tier`, and the outputs `min-tls` and `classical`. |
| Spec 01, settings table | New: `PQTK_BACKEND_CA`, `PQTK_MODE`, `PQTK_SERVICE`, `PQTK_CONFIG`. `PQTK_BACKEND` is `host:port` only. |
| Spec 01, design | New sections "Reload" and "Metrics". More exact text for the backend hop and the log line. Lego is the ACME client. Open questions 4 and 5 are new. |
| Spec 00 | Section 6: the `cnsa` order. Section 4.2.5: the facts from the image tests. |
| `profiles.toml` | `cnsa` has two tiers. New `[servers]` table. |
| New files | `schemas/access-log.v1.json`, `docs/certificates.md`, `docs/handshake-rate.md`. |

## 6. Differences from the plan, and facts not verified

Differences:

- **One Dockerfile** (`images/Dockerfile`) builds all images. Each proxy still has its own directory for its template, entrypoint, README, and Compose example.
- **`pqtk-caddy` has its ACME client off.** The spec said that it keeps the built-in ACME. With ACME on, the self-test has no certificate to test at startup. See section 7, item 1.
- **`PQTK_BACKEND=unix:/path` is refused.** The spec had it. Each proxy has a different syntax and no test covered it.
- **`pqtk-nginx` metrics are four connection gauges.** The official nginx image has no Prometheus module.
- **`pqtk-haproxy` prints text lines on stderr at each start.** The self-test makes handshakes that the server must refuse, and HAProxy logs each one.
- **The matrix row "default cipher"** is AES-128-GCM on `pqtk-caddy`. The plan said AES-256-GCM or ChaCha20. It is the stated limit.
- **A bug found and fixed:** the character check for variables did not work in the shell of the Caddy image. A value with `;` passed that check there. Three more tests cover it on every image.

Not verified:

- An IPv6 backend address, and an IPv6 listener. No image has an IPv6 listener.
- A long-lived connection during a reload. The test makes 500 new connections.
- A `SIGHUP` that arrives in a short window before the entrypoint waits again is handled at the next signal.
- The ACME example against a real CA, and its port 80 mapping. The test uses Pebble inside one Compose network.
- A native Caddy config in JSON. The test uses a Caddyfile.
- TLS 1.2 session resumption, and HTTP/2 or HTTP/3 behavior. `pqtk-caddy` has HTTP/3 off.
- The content of the metrics, beyond the format.
- The proxy defaults for TLS 1.0 and 1.1 with no config.
- The handshake rate on other hardware. The numbers come from one host.

## 7. What I need from you

1. **`pqtk-caddy` with ACME off.** This changes your decision of 2026-12-03. Say "ok", or tell me to build the ACME mode (the self-test must then wait for the first certificate).
2. **No Unix socket backend in version 1.** Say "ok" or tell me to add it.
3. **uid 101 in every image.** The official HAProxy image uses uid 99. One uid for all images means one key file permission for all. Say "ok" or give me the rule you want.
4. **M4.** The next milestone is the config generator. Say "go" and I start.

## 9. After the review (2026-12-04)

You answered the items in section 7: build the ACME mode, add the Unix socket backend, uid 101 is ok.

- **IMG-R27 (new):** `pqtk-caddy` with `PQTK_ACME=on`. `test_caddy_acme.py` uses Pebble: Caddy obtains a P-384 certificate, the self-test waits for it and passes, and `check --verify-cert` passes against the CA root. With no CA, the container stops after `PQTK_ACME_WAIT`. The other three images refuse `PQTK_ACME=on`.
- **IMG-R28 (new):** `PQTK_BACKEND=unix:/path` on all four images, and in stream mode on `pqtk-nginx` and `pqtk-haproxy`. A Unix socket with `PQTK_BACKEND_TLS` other than `off` is refused.
- Not verified: the ACME mode against a public CA, and the TLS-ALPN-01 challenge. The test uses HTTP-01.

## 8. CI

Run 47273905422 on commit `2e30862`:

| Job | Result |
|---|---|
| `e2e` on arm64 | pass |
| `e2e` on x86_64 | pass |
| `crosscheck` | pass |
| `unit` | pass |
| `macos` | pass |
| `lint` | fail: the ShellCheck version on the runner reports SC2015 (info) for one line in `images/nginx/acme/acme.sh`. The local ShellCheck did not. |

The `e2e` job on x86_64 is the proof for M3.8: the profile matrix of all six image variants passes on linux/amd64 and on linux/arm64.
The next commit rewrites that one line as an `if`. Its run is the last line of this section.

Run 47275633679 on commit `40bf089` passed all six jobs: `lint`, `unit`, `e2e` on arm64, `e2e` on x86_64, `macos`, and `crosscheck`.
