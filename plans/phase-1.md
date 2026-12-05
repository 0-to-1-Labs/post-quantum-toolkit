# Phase 1 plan

Date: 2026-12-03. Status: for approval. No code exists yet.
Scope: specs 11 (probe), 01 (proxy images), 02 (config generator), 06 (fallback monitor).
Read `specs/00-context.md` first. Section 12 there holds the test record that this plan rests on.

## 1. What the research changed

Eight findings shape this plan. Each one came from a real handshake or a source read on 2026-12-02 or 2026-12-03.

1. **The official proxy images are already PQ-capable.** nginx, HAProxy, and Caddy negotiate `X25519MLKEM768` by default. Envoy does it with one setting. The images need no source build. The project's value is policy and proof, not the build.
2. **The HAProxy vendor-build claim is false.** The official image is a source build against OpenSSL 3.5.9, and it negotiates hybrid groups.
3. **Group order alone does not give hybrid preference on OpenSSL.** A client that sends only a classical key share gets a classical handshake, unless the server list uses the `/` tuple separator. This is a silent classical fallback. It adds IMG-R18, GEN-R13, and PRB-R13.
4. **Three proxies spell group names in three ways** (`secp384r1`, `SECP384R1`, `P-384`). `profiles.toml` needs an alias table. This adds MON-R14.
5. **Caddy, Traefik, and Apache httpd cannot log the negotiated group.** The monitor cannot cover them. Caddy and Envoy also accept only one hybrid group name.
6. **pqcscan and the former Mozilla generator do not fit as a base.** pqcscan reports supported groups, not the negotiated group. The generator is browser JavaScript. Both get small upstream patches; neither gets wrapped.
7. **rustls cannot offer `SecP384r1MLKEM1024`.** Upstream closed the pull request. The probe proves `cnsa` through `MLKEM1024` only and says so (PRB-R14).

8. **Caddy and Envoy cannot refuse AES-128 in TLS 1.3** (tested 2026-12-03). nginx and HAProxy can. The cipher policy is full on the OpenSSL-based images and partial on the other two.

## 2. Decisions

| Decision | Choice | Source |
|---|---|---|
| Registry | GHCR and Docker Hub | User, 2026-12-02 |
| TLS library for nginx and HAProxy | OpenSSL, from the official images | User |
| FIPS variant | In version 1, as the last milestone | User |
| Names | `pqtk-` (Post Quantum Toolkit). Decided by the user on 2026-12-04; before that date the prefix was `dk-`. The rename is done. | User |
| License | Apache-2.0 | User, 2026-12-03 |
| FIPS group rule | `SecP256r1MLKEM768` first, if `X25519MLKEM768` is not available in FIPS mode | User, 2026-12-03 |
| ACME for `pqtk-nginx` | A documented sidecar; no module | User, 2026-12-03 |
| Probe gap for `secp521r1` and finite-field groups | `not_tested` list in every result, and an optional `--cross-check` through local `openssl` | User, 2026-12-03 |
| Monitor extras | Certificate signature class and Zeek passive mode, both in version 1 | User, 2026-12-03 |
| Packages | GitHub Releases and a Homebrew tap. No crates.io or PyPI until the name is final. | User, 2026-12-03 |
| Generator output for Envoy and Traefik | YAML object by default; `--format full` for a complete config; one full example in `docs/` | User, 2026-12-03 |
| `detect` over SSH | In version 1 | User, 2026-12-03 |
| NSA advisory | The user downloads the PDF; task M0.1 reads it | User, 2026-12-03 |
| Scope additions after public claims of wider risk | Cipher policy, certificate strength, exposure report (Phase 1). SSH first in Phase 2. PKI research early. New spec 12 (VPN keys). Rotation runbook in spec 09. | User, 2026-12-03 |
| Probe base | New code on rustls 0.23 + aws-lc-rs; pqcscan as a test cross-check | Research |
| Generator base | New Python package; tlsref data as a test cross-check | Research |
| Python to probe | Subprocess with `--json`; no PyO3 (PRB-R12) | Research |
| Image base | Thin layer on the official image, pinned by digest | Research |

## 3. Requirement IDs that changed in this session

| ID | Change |
|---|---|
| PRB-R12 | Decided: CLI with `--json`. No PyO3. |
| PRB-R13 | New: the probe tests hybrid preference with a classical-only key share. |
| PRB-R14 | New: `check --profile cnsa` never passes a group that the probe cannot offer. |
| IMG-R2 | Note added: proven for the four official images. |
| IMG-R5 | Exception added for `pqtk-caddy` until UG-1 closes. |
| IMG-R10 | Now names both registries. |
| IMG-R18 | New: hybrid preference under `compat`. |
| IMG-R19 | New: an image that cannot apply a profile exits non-zero before it listens. |
| IMG-R20 | New: FIPS variant for `pqtk-nginx` and `pqtk-haproxy`. |
| GEN-R13 | New: fragments keep profile tiers on OpenSSL-based servers. |
| GEN-R14 | New: omit unsupported groups with a warning; refuse when the hybrid tier is empty. |
| MON-R2 | Caddy deferred until UG-1 closes. |
| MON-R14 | New: group alias normalization. |
| MON-R15 | New: a line with no group counts as `unknown`, never as hybrid. |
| PRB-R15, PRB-R16 | New (2026-12-03): `--cross-check` through local `openssl`; a `not_tested` list in every `check` result. |
| IMG-R20 | Changed (2026-12-03): the FIPS variant can negotiate `SecP256r1MLKEM768` in place of `X25519MLKEM768`. |
| IMG-R21 | New (2026-12-03): ACME sidecar example for `pqtk-nginx`. |
| GEN-R10 | Changed (2026-12-03): exception for `detect --ssh`. |
| GEN-R15, GEN-R16 | New (2026-12-03): full config output for Envoy and Traefik; `detect --ssh`. |
| MON-R16, MON-R17 | New (2026-12-03): certificate signature class; Zeek `ssl.log` input. |
| PRB-R17, PRB-R18 | New (2026-12-03): AES-128 check; certificate key, size, and strength. |
| PRB-R19 | New (M1, 2026-12-03): `pqtk-probe profile` prints the group list of a profile for a server config. |
| IMG-R24, IMG-R25 | New (M1, 2026-12-03): stdout carries JSON log lines only; `PQTK_FALLBACK_GROUPS` cannot change the hybrid tier. |
| IMG-R22, IMG-R23 | New (2026-12-03): cipher policy in the images; plain-word limits at startup. |
| GEN-R17 | New (2026-12-03): cipher list in fragments, with a warning where a server has no setting. |
| MON-R18 | New (2026-12-03): exposure report per service. |
| GDE-R1, GDE-R7 | Changed (2026-12-03): ten guide pages; `EXPECTED` only for an `interim` certificate. Phase 3. |
| GDE-R13, GDE-R14 | New (2026-12-03): rotation runbook; cipher and certificate strength in `pqtk-check`. Phase 3. |
| VPN-R1 to VPN-R10 | New spec 12 (2026-12-03). Phase 2. No fact in it is verified. |

`00-context.md` section 6 also changed: a profile is now an ordered list of tiers, a server omits a group it does not support, and each profile has a cipher list.
Sections 1.5, 2, and 7 changed on 2026-12-03: unverified public claims, two new threats, and two new known limits (forged certificates, secrets already exposed).

## 4. Repository layout

```
profiles.toml                 Profiles, tiers, group classes, group aliases. One file for all tools.
support.toml                  Server support matrix (spec 02 data).
schemas/probe-result.v1.json  JSON Schema for probe output (PRB-R5).
schemas/access-log.v1.json    JSON Schema for the image log line.
crates/
  pqtk-probe-core/              Library: handshake logic, result types, profile check.
  pqtk-probe/                   CLI.
  pqtk-profiles/                Library: reads profiles.toml; class and alias lookup. Probe and monitor share it.
  pqtk-monitor/                 CLI and service.
python/
  pqtk_config/                  Generator package and CLI.
  pqtk_harness/                 Test harness: start a server container, run the probe, assert the group.
images/
  nginx/ haproxy/ caddy/ envoy/   One directory each: Dockerfile, entrypoint, templates, compose example, README.
  _shared/                    Entrypoint library and the versions lockfile.
tests/
  e2e/                        pytest suites that use pqtk_harness.
  fixtures/logs/              Real sample log lines per proxy.
docs/                         User guides.
plans/                        This plan and the roadmap.
specs/                        Specs.
.github/workflows/            CI and release.
```

`profiles.toml` and `support.toml` sit at the root because Rust, Python, and the images all read them.
The Rust crates embed `profiles.toml` at build time. The images copy it. The Python package ships it as package data. One CI test checks that all three copies have the same hash.

## 5. Milestones

Each milestone ends with a demo that you run yourself. Each task lists its requirement IDs and the test that proves it.
Write the test before the code. Run `crypto-change-review` before a task that touches TLS behavior is done.

### M0. Read the advisory

| Task | Covers | Test that proves it |
|---|---|---|
| M0.1 The user downloads the NSA advisory PDF into the repository folder (not committed). Read it. Correct `00-context.md` sections 1.2 and 1.3, and mark them `P`. Report each difference from the press quotes, and each spec that it touches. | `00-context.md` section 10, item 12 | The quotes in section 1.3 match the PDF text, with page numbers. |

M0 does not block M1. It must finish before M3.2, which builds the `cnsa` profile and the default fallback list into the images.
M0.1 is done (2026-12-03). The result is in `plans/m1-report.md`.

### M1. Thin path: one image, one profile, one proof

Goal: prove the core idea. `pqtk-nginx` under `compat`, and a probe that proves the negotiated group.

| Task | Covers | Test that proves it |
|---|---|---|
| M1.1 Create the Cargo workspace, the `uv` project, `profiles.toml` with `compat` only, the Apache-2.0 `LICENSE` file, and a CI job for lint and unit tests. | — | CI is green on an empty change. |
| M1.2 `pqtk_harness`: start a container on a private network with a per-run certificate; expose `probe()` and `openssl_client()` helpers. | — | A harness self-test starts the official `nginx` image and reads `X25519MLKEM768` with `openssl s_client`. It handles both output formats (`00-context.md` 4.2.3). |
| M1.3 `pqtk-probe tls <target> --json`, `default` mode only. Output: `tls_version`, `negotiated_group`, `group_class`, `cipher_suite`, `ok`, `error`. | PRB-R1, PRB-R10, PRB-R11 | e2e: against `openssl s_server -groups X25519MLKEM768/secp384r1`, assert `negotiated_group == "X25519MLKEM768"`. Against `-groups secp384r1`, assert `secp384r1` and class `classical`. A black-hole target returns exit 2 within the timeout. `#![forbid(unsafe_code)]` compiles. |
| M1.4 `pqtk-probe check --profile compat`, minimal: fail when `default` mode negotiates a classical group. | PRB-R7 | e2e: exit 0 against the hybrid server, exit 1 against the classical server. |
| M1.5 `images/nginx`: Dockerfile on `nginx:mainline@sha256:…`, entrypoint that renders the `compat` config with the tuple separator, runs `nginx -t`, starts nginx, runs the self-test, and prints the status line. JSON access log. | IMG-R1, IMG-R2, IMG-R4, IMG-R5, IMG-R7, IMG-R9 (base digest), IMG-R18 | e2e: probe reads `X25519MLKEM768`; `openssl s_client` agrees; a request returns 200 from the sample backend; the log line has `tls_group: "X25519MLKEM768"`. `s_client -groups secp384r1:X25519MLKEM768` still gets the hybrid group. `docker inspect` shows a non-root user. |
| M1.6 Fail-closed test: start the image with a broken group list (`PQTK_FALLBACK_GROUPS` that removes all hybrid groups through a test override). | IMG-R4 | The container exits non-zero and prints the reason. |
| M1.7 Compose example: `pqtk-nginx` in front of a sample HTTP backend. | IMG-R14 | The M1 demo below, in CI. |

**Demo:**
```
docker compose -f images/nginx/compose.yaml up -d
docker compose logs pqtk-nginx | grep 'self-test'        # one line: versions, profile, X25519MLKEM768
cargo run -p pqtk-probe -- tls localhost:8443 --json     # "negotiated_group": "X25519MLKEM768"
openssl s_client -connect localhost:8443 -brief </dev/null 2>&1 | grep 'Negotiated TLS1.3 group'
curl -k https://localhost:8443/ && docker compose logs pqtk-nginx | tail -1   # JSON line with tls_group
```

**Gate:** stop here for your review before the plan widens.

### M2. Probe, complete

| Task | Covers | Test that proves it |
|---|---|---|
| M2.1 `pqtk-profiles` crate; `profiles.toml` with three profiles, tiers, classes, aliases. | PRB (class mapping), MON-R14 (data) | Unit: every group in every profile has a class. Alias lookup maps `P-384`, `SECP384R1`, `secp384r1` to one name. |
| M2.2 Modes `pq-only` and `classical-only`. | PRB-R2 | e2e matrix against three `s_server` configs (hybrid-only, classical-only, mixed): assert the exact group or the exact failure per mode. Nine cells. |
| M2.3 Preference test: a second handshake that sends a classical key share only. Report `hello_retry`. | PRB-R13 | e2e: against `X25519MLKEM768:secp384r1` (colon) the probe reports "server does not prefer hybrid". Against the `/` form it reports hybrid after a retry. |
| M2.4 Leaf certificate: signature algorithm, key class, own OID table that includes ML-DSA. | PRB-R3 | e2e: ECDSA P-384 certificate gives `ecdsa-with-SHA384`, `classical`. An ML-DSA-65 certificate from OpenSSL 3.5 gives `ML-DSA-65`, `pq`. |
| M2.5 `check` for all profiles. Every result has a `not_tested` list. | PRB-R6, PRB-R7, PRB-R14, PRB-R16 | e2e: `pq-required` fails when `classical-only` succeeds. `cnsa` against `MLKEM1024` passes with `not_tested: ["SecP384r1MLKEM1024"]`. `cnsa` against a server with only `SecP384r1MLKEM1024` returns exit 1 and names the limit; it never returns 0. |
| M2.6 JSON Schema v1, published in `schemas/`. Exit codes 0, 1, 2, 64. | PRB-R5 | Every e2e output validates against the schema. A unit test per exit code. |
| M2.7 Target type with a `starttls` field (value `none` only). | PRB-R9 (design part) | Unit: the type parses `smtp` and `postgres` and returns "not supported yet". |
| M2.8 SSH: read `KEXINIT`, report lists, predict the negotiated algorithm. First verify `00-context.md` section 10, item 9, for the algorithm names. | PRB-R4 | e2e against OpenSSH 8.x, 9.9, and 10.x containers: the predicted algorithm equals the `kex: algorithm:` line of a real `ssh -vv`. A fuzz target for the packet parser. |
| M2.9 Static builds: Linux x86_64 and arm64 (musl), macOS arm64. `AWS_LC_SYS` set to never use a system library. | PRB-R8 | CI: `file` reports "statically linked" for both Linux targets; each binary runs the M1 e2e test on its own runner. |
| M2.10 `cargo deny`, `cargo clippy -D warnings`, and a pqcscan cross-check job (pinned commit, in a container). | PRB security reqs | CI: deny passes. Cross-check: each group the probe negotiates is in pqcscan's supported list for the same server. |
| M2.11 `--verify-cert` and `--sni`. | PRB design | e2e: self-signed fails with `--verify-cert`; passes without. |
| M2.13 Cipher policy: offer only the profile's suites in normal handshakes; one extra handshake with AES-128 only; `--allow-aes128-tls13`. First test the rustls API for a per-connection suite list. | PRB-R17 | e2e: nginx with the cipher setting → `accepts_aes128: false`, exit 0. nginx with no setting → exit 1. Caddy → exit 1; with the flag, exit 0 and a finding. `cnsa` with the flag still exits 1. |
| M2.14 Certificate key algorithm, size, and `cert_strength`; thresholds from `profiles.toml`; `--require-cert`. | PRB-R18 | e2e with five certificates: RSA 2048 and P-256 and Ed25519 → `weak`; RSA 3072 and P-384 → `interim`; ML-DSA-65 → `pq`. `--require-cert interim` exits 1 on RSA 2048. |
| M2.12 `--cross-check`: run local `openssl s_client` once per group in `not_tested`; merge the results. | PRB-R15, PRB-R16 | e2e: a server with `-groups secp521r1` only. `check --profile pq-required` without the flag exits 0 and lists `secp521r1` under `not_tested`. With the flag it exits 1. With no `openssl` on `PATH`, or with OpenSSL 3.0, the flag gives exit 2 and a reason. A target string with shell characters reaches `openssl` as one argument. `cnsa` with the flag tests `SecP384r1MLKEM1024` and empties `not_tested`. |

**Demo:**
```
pqtk-probe check localhost:8443 --profile compat --json | jq .      # exit 0
pqtk-probe tls cloudflare.com:443 --mode classical-only             # shows what a classical client gets
pqtk-probe ssh github.com:22
```

### M3. Images, complete

| Task | Covers | Test that proves it |
|---|---|---|
| M3.1 Shared entrypoint: all `PQTK_*` variables, profile rendering from `profiles.toml`, refusal when a profile cannot apply. | IMG-R6, IMG-R19 | e2e per image: each variable changes the rendered config as specified. `PQTK_PROFILE=cnsa` on `pqtk-caddy` exits non-zero before the port opens. |
| M3.2 `pqtk-nginx`: all three profiles, mainline and stable. | IMG-R2, IMG-R3 | Profile matrix (section 6). |
| M3.3 `pqtk-haproxy` on `haproxy:3.3` and `haproxy:lts`. Log through `%[ssl_fc_curve]`. | IMG-R1 to R7, IMG-R18 | Profile matrix. The log value is upper case and the alias table maps it. |
| M3.4 `pqtk-envoy`: explicit `ecdh_curves`; `%DOWNSTREAM_TLS_GROUP%` in the log. Verify `MLKEM1024` on Envoy first. | IMG-R1 to R7, IMG-R19 | Profile matrix for `compat` and `pq-required`. A test proves that the image never starts Envoy with an empty `ecdh_curves`. |
| M3.5 `pqtk-caddy`: `curves x25519mlkem768`; log line with `tls_group: null`; README states the limit. | IMG-R1 to R4, R6, R7, IMG-R5 (exception) | Profile matrix for `compat` and `pq-required`. |
| M3.6 Backend hop: `PQTK_BACKEND_TLS=on|verify` offers the hybrid groups to the backend. | Design "Backend hop" | e2e: a `pqtk-nginx` backend logs `X25519MLKEM768` for the proxy's connection. `verify` fails on an untrusted backend certificate. |
| M3.7 User-mounted native config: the self-test still runs. | Design | e2e: a mounted classical-only config makes the container exit non-zero. |
| M3.8 Multi-arch build: `linux/amd64` and `linux/arm64`. | IMG-R8 | The full profile matrix runs on both architectures (native runners, no emulation). This closes the "amd64 not tested" fact. |
| M3.9 Reload without dropped connections, nginx and HAProxy. | IMG-R13 | e2e: a client loop of 500 requests runs during `SIGHUP`/reload; zero errors; the probe passes after it. |
| M3.10 Stream mode for nginx and HAProxy (`PQTK_MODE=tcp`). | IMG-R17 | e2e: a TCP echo backend behind TLS; the probe passes; the log line carries the group. |
| M3.11 Metrics on port 9145 (`PQTK_METRICS=on`). | Design | e2e: the endpoint answers; default is off. |
| M3.12 README per image with the five known limits and the session-ticket note; Compose example per image. | IMG-R14, IMG-R15 | A CI check finds each limit sentence in each README. Each Compose example passes the M1-style test. |
| M3.13 Security checks: no secrets in layers, TLS 1.0 and 1.1 off. | IMG security reqs | An OpenSSL 1.1.1 client container offers TLS 1.0 and 1.1 and fails. (An OpenSSL 3.5 client cannot make this test.) A layer scan finds no key file. |
| M3.16 Cipher policy in every image, from `profiles.toml`. `pqtk-caddy` and `pqtk-envoy` run the self-test with `--allow-aes128-tls13`. | IMG-R22 | Profile matrix rows "AES-128-only client". On `pqtk-nginx` and `pqtk-haproxy`: failure in TLS 1.3 and TLS 1.2. On `pqtk-caddy` and `pqtk-envoy`: failure in TLS 1.2; success in TLS 1.3, and the startup output names the limit. |
| M3.17 Startup limit lines; `service` field in the log line (`PQTK_SERVICE`). | IMG-R23 | e2e: `compat` prints the fallback line; `pq-required` does not. An RSA 2048 certificate prints the weak-certificate line. The log line validates against `schemas/access-log.v1.json`. |
| M3.15 ACME sidecar Compose example for `pqtk-nginx`. First choose the client (spec 01, open question 1). | IMG-R21 | e2e against a local ACME test server (Pebble) in Compose: the sidecar obtains a certificate, nginx reloads, and the probe passes with `--verify-cert` against the test root. |
| M3.14 Load test: handshake rate with and without hybrid groups. | Validation | A script publishes numbers to `docs/`. Not a pass/fail gate. |

**Demo:** `docker compose up` for each of the four images, then `pqtk-probe check` under each profile, then a classical-only `openssl s_client` that fails under `pq-required`.

### M4. Config generator

| Task | Covers | Test that proves it |
|---|---|---|
| M4.1 `support.toml` schema and loader; first entries for the six servers from `00-context.md` 4.2, all `confidence = "tested"`. | GEN-R3 | Unit: the loader rejects an entry with no source, date, or confidence. |
| M4.2 Version-range logic; refusal with the minimum version; "not verified" for a version below the tested range. | GEN-R2 | Unit tests for ranges. `nginx` + `openssl 3.0.13` returns a refusal that names `>=3.5`. |
| M4.3 `generate()` library API and fragment renderers per server; tier separator; omission warning; `--format full` for Envoy and Traefik; the cipher list, with a warning where a server has no TLS 1.3 setting. First test the cipher directives for Apache httpd and Traefik. | GEN-R1, GEN-R12, GEN-R13, GEN-R14, GEN-R15, GEN-R17, GEN-R9 | Golden files: 6 servers × 3 profiles, with refusals where a server cannot apply a profile. Never TLS 1.0 or 1.1 in any output (a property test). |
| M4.4 CLI: `generate`, `matrix`, `explain`; `--format json`; warnings (fallback present, entry older than 90 days); the verify command in the output. | GEN-R4, GEN-R8 | CLI tests. A frozen-clock test for the 90-day warning. JSON validates against a schema. |
| M4.5 **The real test.** For each matrix entry: load the fragment into the server container, run the server's config check, then `pqtk-probe check`. For Envoy and Traefik, also start the server from the `--format full` output alone. The probe's AES-128 check runs on every entry. | GEN-R6, GEN-R7, GEN-R13, GEN-R15, GEN-R17 | CI matrix. An entry with no passing job fails the release. Includes the classical-key-share case for nginx, HAProxy, and Apache. |
| M4.6 `detect` for nginx, HAProxy, Caddy, Apache. | GEN-R5 | e2e: run `detect` inside each official image; compare with the known versions. |
| M4.7 No network at run time. | GEN-R10 | The test suite runs with sockets disabled (`pytest-socket`), except the `detect --ssh` tests. `mypy --strict` and `ruff` pass. |
| M4.11 `detect --ssh user@host` through the system `ssh` client. | GEN-R16 | e2e: an OpenSSH server container with nginx installed; `detect --ssh` returns the same versions as a local `detect`. A host value that starts with `-` is refused. The test confirms that the tool writes no credential and no `known_hosts` entry of its own. |
| M4.8 Resolve the two open facts: nginx `ssl_ecdh_curve` in a non-default `server` block, and Traefik named TLS options. | GEN open questions 3, 4 | A handshake test for each; record the result in `00-context.md`. |
| M4.9 The images render their config through `pqtk_config` data. | IMG/GEN shared data | One source for directives: the image templates and `support.toml` cannot disagree (a CI comparison test). |
| M4.10 Static matrix page in `docs/` (pre-rendered; no Pyodide). | Design "Web form" | The page builds from `support.toml` in CI. |

**Demo:**
```
uvx --from ./python pqtk-config generate --server haproxy --server-version 3.4.9 --tls-lib openssl --tls-lib-version 3.5.9 --profile pq-required
uvx --from ./python pqtk-config generate --server nginx --server-version 1.24.0 --tls-lib openssl --tls-lib-version 3.0.13 --profile compat   # refuses, names the minimum
```

### M5. Fallback monitor

| Task | Covers | Test that proves it |
|---|---|---|
| M5.1 Parser for the spec 01 JSON line; alias normalization; `unknown` handling. | MON-R1, MON-R10, MON-R14, MON-R15 | Unit tests with real lines captured from each image in M3 (`tests/fixtures/logs/`). A fuzz target; a malformed line never panics. |
| M5.2 Native parsers and documented `log_format` snippets for stock nginx, HAProxy, Envoy. | MON-R2 | Unit tests with real lines from the stock images with the documented snippet. |
| M5.3 Aggregation; address truncation by default (/24, /48); keyed-hash option. | MON-R7 | Unit: the store never holds a full address in default mode. |
| M5.4 SQLite store with daily roll-ups; file tail with rotation handling. | MON-R8 | e2e: write 100,000 lines across three rotations (rename and copy-truncate); the count is exact. |
| M5.5 Prometheus endpoint on localhost; bounded labels; top-N gauge. | MON-R3, MON-R4 | Unit: one million distinct clients produce at most N series. The endpoint binds 127.0.0.1 by default. |
| M5.6 `report` with table, JSON, CSV; readiness verdict with threshold and window. | MON-R5, MON-R6, MON-R13 | Unit with a fixed data set: verdict flips at the threshold and at the window edge. |
| M5.7 Replay test: drive a known mix of handshakes with `pqtk-probe` at `pqtk-nginx`; assert the report. | Validation | e2e: 70 hybrid, 30 classical → the report shows 70% and 30%. |
| M5.8 Throughput benchmark. | MON-R9 | Bench: ≥ 50,000 lines per second on one core on the CI runner. A regression gate at 40,000. |
| M5.9 Run modes: sidecar container, systemd unit file, one-shot batch. | MON-R12 | e2e: the sidecar reads a shared log volume in the Compose example. Batch mode on a file prints a report. |
| M5.11 Certificate signature class. First verify the log field per proxy; the fallback is a static value that the image entrypoint reads from its own certificate. Add `tls_cert_sig` to the image log line and to `schemas/access-log.v1.json`. | MON-R16 | e2e: `pqtk-nginx` with an ECDSA certificate reports 100% `classical`; with an ML-DSA-65 certificate it reports 100% `pq`. A stock log with no field reports "not available". |
| M5.13 `exposure` report per service: first and last classical handshake, count, share, weakest cipher; table, JSON, CSV; the data start date and the "earlier traffic is unknown" line. | MON-R18 | Unit with a fixed data set of three services. e2e: two `pqtk-nginx` services with different `PQTK_SERVICE` values, one with classical traffic; the report lists exactly that one, with the right dates. The limit line is in every output format. |
| M5.12 Zeek passive mode. First verify the `ssl.log` group field and its names on a current Zeek release, with a real capture of a hybrid handshake against `pqtk-nginx`. Then write the parser (JSON and TSV). | MON-R17 | Unit tests with the captured `ssl.log` lines. e2e: Zeek in a container watches the replay test from M5.7; the Zeek-based report equals the proxy-log report. A fuzz target. |
| M5.10 Vector and Fluent Bit recipes; Grafana dashboard JSON and alert rules. | MON-R11 | e2e: each recipe counts the same replay data set and matches the monitor's totals. The dashboard JSON passes a lint. |

**Demo:**
```
docker compose -f images/nginx/compose.monitor.yaml up -d
./tests/e2e/mix.sh 70 30            # 70 hybrid and 30 classical handshakes
pqtk-monitor report --since 1h        # shares, top classical clients, verdict "not ready"
curl -s localhost:9145/metrics | grep pqtk_tls_handshakes_total
```

### M6. Release, signing, and automation

| Task | Covers | Test that proves it |
|---|---|---|
| M6.1 Release workflow for images (section 8). Tags `<proxy>-<tls-lib>-pqtk<n>`. No `latest`. | IMG-R10, IMG-R16 | A release to a test namespace; `cosign verify` and `cosign verify-attestation` pass for both registries; the digests match. |
| M6.2 Release workflow for the probe and the monitor binaries, and the Python package. A Homebrew tap repository with formulas for `pqtk-probe` and `pqtk-monitor`; each formula pins the release URL and its SHA-256. | Hard rule 7 | `cosign verify-blob` passes on each binary; `gh attestation verify` passes. `brew install` from the tap on macOS arm64 gives a binary with the released checksum. |
| M6.3 Update automation: Renovate with digest pinning for base images, crates, and Python; a scheduled job that opens a rebuild pull request on a new upstream tag. | IMG-R9, IMG-R11 | A dry run against a stale pin opens a pull request. The schedule runs every 6 hours. |
| M6.4 Security-fix runbook and a rehearsal. | IMG-R12 | A timed drill from "upstream fix tagged" to "signed image in both registries". Record the time. |
| M6.5 Scheduled re-test of every `support.toml` entry against current upstream releases; open an issue on a change. | GEN-R11 | A forced failure opens an issue in a test repository. **Done 2026-12-04**, in this repository (issue 1, closed). |
| M6.6 Rename task. **Done 2026-12-04:** the user chose Post Quantum Toolkit; the prefix `dk-` became `pqtk-`. | Decision | `grep` finds no old name in a tracked file. |

**Status (2026-12-04):** every step that publishes nothing is built and tested locally; see `plans/m6-report.md`. No workflow has run in GitHub, and nothing is published.

**Demo:** `cosign verify ghcr.io/<org>/pqtk-nginx:<tag>` and the same for Docker Hub, then `cosign verify-blob` on a probe binary.

### M7. FIPS variant

This milestone starts with facts, not code. None of its facts are verified today.

| Task | Covers | Test that proves it |
|---|---|---|
| M7.1 Verify, with the `verify-upstream-fact` skill and the NIST CMVP list: which module has a validation certificate that covers ML-KEM — the OpenSSL 3.5 FIPS provider or AWS-LC FIPS? Record the certificate numbers. **Gate: report to the user before M7.2.** | IMG open question 2 | A `P`-level entry in `00-context.md`. |
| M7.2 Write the design into spec 01: module, build method, and the exact claim text. | IMG-R20 | Spec review. |
| M7.3 Build `pqtk-nginx:…-fips` and `pqtk-haproxy:…-fips`. If the module is the OpenSSL FIPS provider, the base stays the official image plus provider config. If it is AWS-LC, this is a source build with verified tarballs. | IMG-R20, IMG-R9 (tarballs) | The profile matrix passes. The startup line names the module and the mode. A test proves that a non-approved group (`X25519` standalone) fails in FIPS mode. |
| M7.4 README text: no compliance claim. | IMG-R15 | The limits check from M3.12. |

Decided rule (2026-12-03): if `X25519MLKEM768` is not available in FIPS mode, the FIPS variant puts `SecP256r1MLKEM768` first. IMG-R20 permits this. M7.1 must still find out whether the case occurs.
Effect to measure in M7.3: a client that sends a key share for `X25519MLKEM768` only needs a HelloRetryRequest, or it falls back to a classical group under `compat`. Test both cases and state the result in the README.

## 6. The profile matrix (the standard image test)

Every image and every generator entry runs this matrix. "—" means the image must refuse the profile (IMG-R19).

| Check | `compat` | `pq-required` | `cnsa` |
|---|---|---|---|
| `pqtk-probe check` | pass | pass | pass (OpenSSL images), — (Caddy, Envoy) |
| Hybrid client (`openssl s_client`, independent) | `X25519MLKEM768` | `X25519MLKEM768` | `MLKEM1024` for a client that offers it; `SecP384r1MLKEM1024` for a client with that group only |
| Classical-only client | `secp384r1` | handshake failure | handshake failure |
| Classical key share, hybrid offered (IMG-R18) | `X25519MLKEM768` | `X25519MLKEM768` | n/a |
| TLS 1.2 client | success with `secp384r1` | failure | failure |
| TLS 1.1 client (OpenSSL 1.1.1) | failure | failure | failure |
| AES-128-only client, TLS 1.3 | failure on nginx and HAProxy; success with a stated limit on Caddy and Envoy | same | failure |
| AES-128-only client, TLS 1.2 | failure | n/a | n/a |
| Negotiated cipher suite, default client | AES-256-GCM (nginx, HAProxy, Envoy); AES-128-GCM on Caddy, the stated limit | same | AES-256-GCM |
| Request through to backend | 200 | 200 | 200 |
| Log line `tls_group` | canonical name after alias | same | same |

## 7. CI design

Platform: GitHub Actions. Every action is pinned by commit SHA. Workflows request the least permissions.

| Workflow | Trigger | Jobs |
|---|---|---|
| `lint` | every push | `cargo fmt --check`, `clippy -D warnings`, `cargo deny check`, `ruff`, `mypy --strict`, `hadolint`, `shellcheck`, data-file hash check |
| `unit` | every push | `cargo test`, `pytest` (sockets disabled for `pqtk_config`) |
| `e2e-probe` | pull request | The `s_server` matrix; SSH containers; pqcscan cross-check |
| `e2e-images` | pull request that touches `images/`, `profiles.toml`, or the probe | Build each image; run the profile matrix on `ubuntu-24.04` and `ubuntu-24.04-arm` runners |
| `e2e-generator` | pull request that touches `python/` or `support.toml` | One job per matrix entry: config check, then `pqtk-probe check` |
| `e2e-monitor` | pull request that touches `crates/pqtk-monitor` | Replay test, rotation test, benchmark gate |
| `fuzz` | nightly | SSH parser and log parsers, 10 minutes each |
| `retest` | scheduled, every 6 hours | Upstream release detection (IMG-R11); weekly full `support.toml` re-test (GEN-R11) |
| `release-*` | tag | Section 8 |

Rules:
- A job that asserts a negotiated group uses two independent clients: `pqtk-probe` and `openssl s_client` from a pinned OpenSSL 3.5 container.
- Test certificates and keys are made per run. None are in the repository.
- A pull request cannot merge when an e2e job for a changed data entry did not run.

## 8. Release and signing

**Images.**
1. A tag `images/<proxy>/v<n>` starts the workflow.
2. Buildx builds `linux/amd64` and `linux/arm64` from the digest-pinned base, with `--provenance=mode=max` and `--sbom=true`.
3. The profile matrix runs against the built digest. A failure stops the release.
4. The workflow pushes to GHCR. It copies the same digest to Docker Hub with `crane copy`. It does not rebuild.
5. `cosign sign` (keyless, GitHub OIDC) signs the digest in each registry. `cosign attest` adds the SPDX SBOM.
6. The tag is `<proxy-version>-<tls-lib-version>-pqtk<n>`, for example `1.31.10-openssl3.5.9-pqtk1`. No `latest` tag (IMG-R16). The FIPS variant adds `-fips`.
7. The release notes carry the digest, the verify commands, and the test matrix result.

Docker Hub needs an organization and an access token. You must create both. The token is a repository secret with push scope only.

**Binaries (`pqtk-probe`, `pqtk-monitor`).** Build the three targets on native runners. Publish to GitHub Releases with `SHA256SUMS`, a cosign keyless signature per file, and a GitHub build attestation. `Cargo.lock` is committed. `cargo deny` gates the release.

**Homebrew.** A tap repository holds one formula per binary. The release workflow opens a pull request on the tap with the new URL and checksum. A tap can be renamed later; that is why it comes before crates.io.

**Python (`pqtk-config`).** Build with `uv build` from `uv.lock`. Publish to GitHub Releases with the same signatures.

**Not in Phase 1:** crates.io and PyPI. A published name there is permanent, and the user must confirm each published name first.

**License.** Apache-2.0. Every release artifact carries the `LICENSE` file. `cargo deny` checks that each dependency license is compatible.

**Versioning.** Each component has its own semantic version. `profiles.toml` and `support.toml` carry a data date. The probe JSON schema has its own integer version.

## 9. Requirement map

Every Phase 1 requirement appears once. "Deferred" has a reason.

### Spec 11 (PRB)

| ID | Task | ID | Task |
|---|---|---|---|
| PRB-R1 | M1.3 | PRB-R8 | M2.9 |
| PRB-R2 | M2.2 | PRB-R9 | M2.7 (type design). STARTTLS itself: **deferred**; the spec says "a later version". |
| PRB-R3 | M2.4 | PRB-R10 | M1.3 |
| PRB-R4 | M2.8 | PRB-R11 | M1.3 |
| PRB-R5 | M2.6 | PRB-R12 | M1.2 (harness calls the CLI); decided |
| PRB-R6 | M2.5 | PRB-R13 | M2.3 |
| PRB-R7 | M1.4, M2.5 | PRB-R14 | M2.5 |
| PRB-R15 | M2.12 | PRB-R16 | M2.5, M2.12 |
| PRB-R17 | M2.13 | PRB-R18 | M2.14 |

### Spec 01 (IMG)

| ID | Task | ID | Task |
|---|---|---|---|
| IMG-R1 | M1.5, M3.3–M3.5 | IMG-R11 | M6.3 |
| IMG-R2 | M1.5, M3.2–M3.5 | IMG-R12 | M6.4 |
| IMG-R3 | M3.2–M3.5 | IMG-R13 | M3.9 |
| IMG-R4 | M1.5, M1.6 | IMG-R14 | M1.7, M3.12 |
| IMG-R5 | M1.5, M3.3, M3.4; `pqtk-caddy` **deferred** until UG-1 closes | IMG-R15 | M3.12 |
| IMG-R6 | M3.1 | IMG-R16 | M6.1 |
| IMG-R7 | M1.5, M3.3–M3.5 | IMG-R17 | M3.10 |
| IMG-R8 | M3.8 | IMG-R18 | M1.5, M3.3; n/a for Caddy and Envoy by design (tested in the matrix anyway) |
| IMG-R9 | M1.5 (digests), M6.3, M7.3 (tarballs) | IMG-R19 | M3.1 |
| IMG-R10 | M6.1 | IMG-R20 | M7 |
| IMG-R21 | M3.15 | IMG-R22 | M3.16 |
| IMG-R23 | M3.17 | | |

### Spec 02 (GEN)

| ID | Task | ID | Task |
|---|---|---|---|
| GEN-R1 | M4.3 | GEN-R8 | M4.4 |
| GEN-R2 | M4.2 | GEN-R9 | M4.3. Caddy, Traefik, Apache: no directive exists (UG-1, UG-3, UG-5); the fragment says so. |
| GEN-R3 | M4.1 | GEN-R10 | M4.7 |
| GEN-R4 | M4.4 | GEN-R11 | M6.5 |
| GEN-R5 | M4.6 | GEN-R12 | M4.3 |
| GEN-R6 | M4.5 | GEN-R13 | M4.3, M4.5 |
| GEN-R7 | M4.5 | GEN-R14 | M4.3 |
| GEN-R15 | M4.3, M4.5 | GEN-R16 | M4.11 |
| GEN-R17 | M4.3, M4.5 | | |

### Spec 06 (MON)

| ID | Task | ID | Task |
|---|---|---|---|
| MON-R1 | M5.1 | MON-R9 | M5.8 |
| MON-R2 | M5.2; Caddy **deferred** until UG-1 closes | MON-R10 | M5.1 |
| MON-R3 | M5.5 | MON-R11 | M5.10 |
| MON-R4 | M5.5 | MON-R12 | M5.9 |
| MON-R5 | M5.6 | MON-R13 | M5.6 |
| MON-R6 | M5.6 | MON-R14 | M2.1, M5.1 |
| MON-R7 | M5.3 | MON-R15 | M5.1 |
| MON-R8 | M5.4 | MON-R16 | M5.11 |
| MON-R17 | M5.12 | MON-R18 | M5.13 |

Not a requirement, and not in Phase 1: the Pyodide web form. M4.10 ships a pre-rendered page.

## 10. Risks

| Risk | Effect | Response |
|---|---|---|
| A Debian security update changes OpenSSL behavior inside a pinned official image tag. | A released image and a rebuilt image differ. | Pin by digest. The profile matrix runs on every rebuild. M6.3 opens the pull request; a person merges. |
| The project does not control patch speed for the base images. | IMG-R12 (48 hours) depends on Docker Official Images and Debian. | State the dependency in the README. Measure it in the M6.4 drill. If it fails, the fallback is a source build, which costs much more. |
| Upstream changes a default group list or a log field. | A config goes classical with no error. | The self-test fails closed (IMG-R4). The scheduled re-test (GEN-R11) reports it. |
| rustls stays without `SecP384r1MLKEM1024`. | The probe cannot fully prove `cnsa`. | PRB-R14 keeps the output honest. CI adds an `openssl s_client` cross-check. UG-8 asks upstream again. |
| The probe cannot offer `secp521r1` or finite-field groups. | Without `--cross-check`, a `pq-required` check can pass for a server that accepts only those. | Every result lists them under `not_tested` (PRB-R16). `--cross-check` closes the gap (PRB-R15). The image CI always runs with the flag. |
| `--cross-check` and `detect --ssh` each start an external program. | A new attack surface in tools that had none: argument injection, a wrong binary on `PATH`. | Argument vectors only, no shell. Reject values that start with `-`. Tests in M2.12 and M4.11. Run `crypto-change-review`. |
| Zeek and certificate-class support rest on facts that are not verified. | M5.11 or M5.12 can grow, or Zeek can lack a usable group field. | Each task starts with a fact check. If Zeek cannot report the group, stop and report to the user; do not ship a parser that guesses. |
| Phase 1 grew by twelve requirements on 2026-12-03. | A later first release. | None is in M1. M5.11, M5.12, M5.13, M4.11, and M3.15 are leaf tasks; they can slip without a block on other work. The cipher tasks (M2.13, M3.16) are not leaf tasks: the profile matrix depends on them. |
| Caddy and Envoy accept AES-128 in TLS 1.3, and Caddy selects it for a default OpenSSL client. | Two of four images cannot meet the cipher policy. Users can assume all four are equal. | IMG-R22 and IMG-R23 state the limit at startup. The README comparison table shows it. Upstream fixes are unlikely: Go and BoringSSL fix the list by design. |
| Our release signatures are classical. Cosign keyless signs with ECDSA P-256 (reported; not verified). | The project tells users to distrust P-256 and signs its own images with it. A forged signature defeats IMG-R10. | No fix is known today. Verify Sigstore's PQ plans with the `verify-upstream-fact` skill during M6.1. State the limit in the release notes. Publish SHA-256 digests through a second channel (the Git tag message). |
| The scope additions rest on unverified public claims. | Work on a threat that is not real, or wrong advice in a README. | `00-context.md` section 1.5 labels the claims. Each addition is useful without them: AES-256, stronger certificates, and rotation are sound practice. No tool text cites the claims. |
| The stricter cipher list breaks old TLS 1.2 clients that lack AES-256-GCM and ChaCha20. | More failed clients under `compat`. | Such clients are rare (reported, not measured). The monitor counts handshake failures only where the proxy logs them. Spec 05 measures it in Phase 2. |
| FIPS in version 1 rests on facts that are not verified. | M7 can grow into a source-build pipeline, or `X25519MLKEM768` can be unavailable in FIPS mode. | M7.1 is a gate. M7 is last, so it cannot delay M1 to M6. |
| Caddy and Traefik cannot log the group. | The monitor is blind for them; users can assume coverage. | README limits; MON-R15; UG-1 and UG-3 patches. |
| Two registries can drift. | A tag has different digests in each. | Copy by digest; never rebuild; M6.1 compares digests. |
| The self-test proves the local listener only. | A load balancer in front can still end TLS classically. | The README says so. The demo shows a probe from outside. |
| `pqtk-` rename late in the phase. | Image names, binary names, metric names, and environment variables all change. | Keep every name behind one constant per language from M1.1. M6.6 does the rename before the first public release. |
| The NSA advisory text is not read. | The `cnsa` profile and the fallback choice rest on press quotes. | Ask the user to download the PDF (section 11, item 1). No Phase 1 default depends on a quote that is in doubt. |

## 11. Facts still not verified

1. The NSA advisory text: **done 2026-12-03 (M0.1)**. The Internet-Draft `draft-becker-cnsa2-tls-profile` that the advisory cites is read also (`00-context.md` section 6.1). It accepts `MLKEM1024` only. **Decided 2026-12-04:** `MLKEM1024` first, then `SecP384r1MLKEM1024`, in two tiers.
2. Every FIPS fact: module validation status for ML-KEM, group availability in FIPS mode, AWS-LC support in nginx and HAProxy. (M7.1)
3. `linux/amd64` behavior of all images. **Done for `pqtk-nginx` and the probe (T, 2026-12-04):** the full e2e suite passes on an x86_64 CI runner. The other images: the same CI job runs their profile matrix (M3.8); see `plans/m3-report.md` for the run.
4. The minimum version of each proxy and TLS library that supports a hybrid group. Only the current releases are tested. (M4.2 handles this honestly; M6.5 can extend the range.)
5. nginx `ssl_ecdh_curve` in a non-default `server` block on a shared listen socket. **Done (T, 2026-12-04, M4.8):** it has no effect there (UG-10).
6. Traefik named TLS options on a router with no host rule. **Done (T, 2026-12-04, M4.8):** Traefik uses the default option and logs an error.
7. Envoy with `MLKEM1024`. **Done (T, 2026-12-04, M3.4):** Envoy 1.39.6 negotiates it.
8. Static probe builds for `x86_64-unknown-linux-musl` and macOS arm64. **Done (T, 2026-12-04, M2.9):** CI checks both. The macOS binary links only libraries of macOS.
9. SSH key exchange names and default lists. **Done (T, 2026-12-03, M2.8)** for OpenSSH 8.8, 9.9, and 10.3 (`00-context.md` section 4.5). Still open: the ML-DSA host key type (`00-context.md` section 10, item 9).
10. TLS 1.2 session resumption: the logged group in each proxy, and the rustls return value.
11. Browser behavior against a `cnsa` server. A default OpenSSL 3.5 client fails against it.
12. Apache httpd: the absence of a group variable rests on two guessed names, not on a source read. (UG-5)
13. Whether TLS 1.0 and 1.1 are off in each official image by default. **Done for the image configs (T, 2026-12-04, M3.13):** an OpenSSL 1.1.1 client fails with both versions against every image. The proxy defaults with no config are still not tested; no project config relies on them.
14. Zeek: the `ssl.log` field and name format for the negotiated group. **Done (T, 2026-12-04, M5.12):** field `curve`, OpenSSL names, Zeek 9.0.2.
15. The log field for the server certificate signature algorithm in each proxy. **Done 2026-12-04 (M5.11):** no proxy has one; the images read the certificate file.
16. Which ACME client fits the sidecar example. **Done (T, 2026-12-04, M3.15):** lego 5.8.2.
17. The rustls API for a per-connection cipher suite list. **Done (T, 2026-12-03, M2.13).**
18. Cipher directives for Apache httpd and Traefik; Traefik TLS 1.3 behavior with AES-128. **Done (T, 2026-12-04, M4.3):** see `00-context.md` section 4.2.5.
19. The signature algorithm of cosign keyless signing, and Sigstore's PQ plans. **Partly done (P, 2026-12-04):** cosign 3.1.6 signs with ECDSA P-256 by default and offers ECDSA and RSA only (`doc/cosign_sign-blob.md` at tag `v3.1.6`). Sigstore's PQ plans are not verified.
20. Every fact in spec 12. Phase 2.
21. The public claims in `00-context.md` section 1.5.
22. Reports from the agents that I did not re-run myself: the pqcscan and tlsref source reads, and the rustls test matrix. The test sources are in the session scratchpad, not in the repository.

## 12. Upstream contributions

`specs/upstream-gaps.md` holds eight entries, UG-1 to UG-8. Send them in this order:

1. **UG-4 (tlsref #23):** attach the tuple-syntax handshake evidence to the open issue. It is the cheapest and it helps the most users.
2. **UG-1 and UG-2 (Caddy):** two small patches. UG-1 removes an exception from IMG-R5 and MON-R2.
3. **UG-3 (Traefik)** and **UG-5 (Apache httpd):** log fields. Confirm UG-5 by a source read first.
4. **UG-6 (Envoy)** and **UG-8 (rustls):** start with an issue, not a patch.
5. **UG-7 (pqcscan):** four small fixes, low priority.

No patch is written in Phase 1 milestones M1 to M3. The first patch work fits beside M4.

## 13. Order and parallel work

M1 is first and alone. After the M1 gate:

- M2 (probe) and M3 (images) run in parallel after M2.1 to M2.5; M3 needs `check` for all profiles.
- M4 (generator) needs M2. Task M4.9 needs M3.
- M5 (monitor) needs M2.1 and the log lines from M3. M5.11 changes the image log line, so it needs a small image release.
- M0 runs when the PDF arrives. It must finish before M3.2.
- M6 needs M3 for images; its binary part needs M2 and M5.
- M7 is last. Built and tested on 2026-12-04; see `m7-report.md`.
