# M1 report

Date: 2026-12-03. Branch: `m1-thin-path`. Platform: linux/arm64 (Colima `alexbuild`, Docker 29.5.2).
Status: M1.1 to M1.7 are done. M0.1 is done. I stopped at the M1 gate. Nothing of M2 exists.
The M1 work is not committed. The baseline commit `25aa291` holds the earlier spec and plan changes.

Test totals: 31 Rust tests and 68 Python tests pass (11 unit, 57 end-to-end with real handshakes).
`cargo fmt`, `cargo clippy -D warnings`, `cargo deny check`, `ruff`, `mypy --strict`, `shellcheck`, and `hadolint` pass.

## 1. The demo, with the real output

This host has the standalone `docker-compose` binary only, so the commands use that form.
The host has no Rust toolchain, so `cargo run` ran in the pinned `rust` container on the host network.

```
$ docker-compose -f images/nginx/compose.yaml up -d
$ docker-compose -f images/nginx/compose.yaml logs pqtk-nginx | grep 'self-test'
pqtk-nginx-1  | pqtk-nginx: self-test PASS: nginx/1.31.10, OpenSSL 3.5.9, profile compat, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384

$ cargo run -q -p pqtk-probe -- tls localhost:8443 --json
{
  "schema": 1,
  "target": "localhost:8443",
  "protocol": "tls",
  "mode": "default",
  "ok": true,
  "tls_version": "1.3",
  "negotiated_group": "X25519MLKEM768",
  "group_class": "hybrid",
  "cipher_suite": "TLS_AES_256_GCM_SHA384",
  "error": null,
  "duration_ms": 24
}
exit=0

$ openssl s_client -connect localhost:8443 -brief </dev/null 2>&1 | grep 'Negotiated TLS1.3 group'
Negotiated TLS1.3 group: X25519MLKEM768            # host client, OpenSSL 4.1.0
Negotiated TLS1.3 group: X25519MLKEM768            # the same command in the OpenSSL 3.5.9 container

$ curl -k https://localhost:8443/        # curl with OpenSSL 3.5.9, in a container
HTTP 200
{"time":"2026-12-03T19:07:02+00:00","service":"0b7f7a84bb17","client_addr":"172.18.0.4","tls_version":"TLSv1.3","tls_group":"X25519MLKEM768","tls_cipher":"TLS_AES_256_GCM_SHA384","method":"GET","path":"/","status":200}
```

One result differs from the plan's demo. The macOS system `curl` uses LibreSSL 3.3.6, which cannot offer a hybrid group.
Its request got HTTP 200, and the access log recorded the truth:

```
{"time":"2026-12-03T19:06:50+00:00","service":"0b7f7a84bb17","client_addr":"172.18.0.1","tls_version":"TLSv1.3","tls_group":"secp384r1","tls_cipher":"TLS_CHACHA20_POLY1305_SHA256","method":"GET","path":"/","status":200}
```

This is the classical fallback of `compat`, and the log shows it. The startup output also says so:

```
pqtk-nginx: limit: classical fallback is ON (secp384r1): old clients connect with no PQ protection
```

More checks from the same run:

| Check | Result |
|---|---|
| `pqtk-probe check localhost:8443 --profile compat` | `PASS`, exit 0 |
| `openssl s_client -groups secp384r1:X25519MLKEM768` (classical key share first, IMG-R18) | `Negotiated TLS1.3 group: X25519MLKEM768` |
| `openssl s_client -groups secp384r1` (classical-only client) | `Peer Temp Key: ECDH, secp384r1, 384 bits` |
| `docker inspect` user | `101:101` |

## 2. The fail-closed proof (M1.6)

The test replaces the config template in the container with one that has `ssl_ecdh_curve secp384r1;`. No hybrid group is left.
nginx accepts the config and starts. The self-test makes a real handshake, sees a classical group, stops nginx, and exits.

```
pqtk-nginx: self-test FAILED (probe exit code 1). This container cannot prove PQ key exchange. It stops now.
pqtk-nginx:   FAIL: 127.0.0.1:8443 against the profile compat
pqtk-nginx:   target: 127.0.0.1:8443
pqtk-nginx:   mode: default
pqtk-nginx:   ok: true
pqtk-nginx:   tls_version: 1.3
pqtk-nginx:   negotiated_group: secp384r1
pqtk-nginx:   group_class: classical
pqtk-nginx:   cipher_suite: TLS_AES_256_GCM_SHA384
pqtk-nginx:   failure: the default handshake negotiated the classical group secp384r1; the compat profile needs a hybrid group for a client that offers one
container exit code: 1
```

Eleven more tests show a non-zero exit with a printed reason before the port opens: a group list that nginx rejects,
no `PQTK_BACKEND`, a fallback list with a hybrid group, an unknown group, two config-injection values, a profile that M1 does not have,
a port below 1025, a key file that is not readable, and a bad `PQTK_SELFTEST` value.

## 3. Requirements

| ID | Test | Result |
|---|---|---|
| PRB-R1 | `tests/e2e/test_probe_tls.py`: `test_tls_reports_the_hybrid_group`, `test_tls_reports_the_classical_group` (against `openssl s_server`; `s_client` agrees) | pass |
| PRB-R7 | `test_check_compat_passes_on_a_hybrid_server` (exit 0), `test_check_compat_fails_on_a_classical_server` (exit 1); unit tests in `check.rs` | pass |
| PRB-R10 | `crates/pqtk-probe/tests/cli.rs`: `a_black_hole_target_gives_exit_2_within_the_timeout` (a listener that never answers; 2 s limit); e2e: unreachable, refused, and unknown-host targets give exit 2 | pass |
| PRB-R11 | `unsafe_code = "forbid"` as a workspace lint in `Cargo.toml`; the build and `clippy` pass | pass |
| PRB-R12 | The harness calls the CLI with `--json` (`Harness.probe`) | pass |
| PRB-R19 (new) | `test_profile_prints_the_openssl_group_list`, `test_profile_fallback_override_cannot_remove_the_hybrid_tier`; unit tests in `pqtk-profiles` | pass |
| IMG-R1 | `test_the_nginx_binary_is_the_official_one`: SHA-256 of `nginx`, `libssl`, and `libcrypto` equals the official image | pass |
| IMG-R2 (`compat`) | `test_probe_and_openssl_read_the_hybrid_group` | pass |
| IMG-R4 | `test_the_self_test_prints_one_status_line`, `test_a_group_list_with_no_hybrid_group_stops_the_container`, `test_selftest_off_says_that_there_is_no_proof` | pass |
| IMG-R5 | `test_a_request_reaches_the_backend_and_the_log_records_the_group`, `test_a_classical_only_client_gets_the_fallback_group_and_the_log_says_so` | pass |
| IMG-R7 | `test_the_image_runs_as_a_non_root_user` (config user, and the uid of every process) | pass |
| IMG-R9 (base digest) | `tests/unit/test_versions.py` (Dockerfile, Compose file, and `versions.env` agree; every pin has a digest) | pass |
| IMG-R14 | `tests/e2e/test_compose_example.py` (five tests: the demo) | pass |
| IMG-R18 | `test_a_classical_key_share_still_gets_the_hybrid_group` | pass |
| IMG-R24 (new) | `test_stdout_holds_json_lines_only` | pass |
| IMG-R25 (new) | `test_fallback_groups_replaces_the_fallback_tier_only`, `test_an_empty_fallback_list_refuses_classical_clients`, three refusal cases | pass |
| M1.1 "CI is green" | `.github/workflows/ci.yml`: run 47194139424 on GitHub, jobs `lint`, `unit`, `e2e` (see section 8) | pass |
| M1.2 harness self-test | `tests/e2e/test_harness_selftest.py` (six tests; both `s_client` formats) | pass |

## 4. The `crypto-change-review` result

I worked through the checklist for M1.3, M1.4, M1.5, and M1.6. No item is an open "no" for the M1 scope. Three items need your attention.

| Section | Result |
|---|---|
| 1. No new cryptography | Pass. rustls and aws-lc-rs make the handshake. nginx and OpenSSL are byte-identical to the official image. No hand-built protocol message. |
| 2. Policy | Pass, with note A. Group lists come from `profiles.toml` only; the entrypoint and the template hold none. TLS 1.0 and 1.1 are off. The default fallback excludes `X25519` and `secp256r1` (a client with only those is refused; tested). Hybrid groups are first. |
| 3. Proof | Pass, with note B. Each group assertion is a real handshake with two clients. The self-test fails closed (section 2). The access log records the group. The `pq-required` negative test does not apply: M1 has no such profile. |
| 4. Facts | Pass. Every version in the change came from a test today (section 6). `profiles.toml` and `versions.env` carry a date. |
| 5. Keys and secrets | Pass. The probe reads no private key. The entrypoint prints the key path only. Test keys are made per run in a Docker volume, mode 0400. None are in the repository. |
| 6. Supply chain | Pass, with note C. Base images, actions, and the `hadolint` image are pinned by digest or SHA. `Cargo.lock` and `uv.lock` exist. `cargo deny check` passes: advisories, bans, licenses, sources. The image build installs no package. |
| 7. Failure and rollback | Pass. Each failure prints a reason. The image changes no host. |
| 8. Claims | Pass. The README states the seven known limits and the M1 limits. No text says "quantum safe" or claims compliance. |

- **Note A.** The template holds `ssl_protocols TLSv1.2 TLSv1.3` as text. It does not come from `min_tls` in `profiles.toml` yet. This is correct for `compat`. M3.1 must render it from the profile.
- **Note B. The self-test has a known gap.** It makes one handshake with a client that offers hybrid groups first. A config with `:` in place of `/` passes the self-test, although a client with a classical key share then gets a classical connection. The build tests catch it (IMG-R18); the container self-test does not. PRB-R13 (M2.3) closes the gap. The README states it.
- **Note C.** The image is not signed and has no SBOM (M6). The README says "do not use it in production".

## 5. Spec changes

| ID | Change | File |
|---|---|---|
| PRB-R19 | New. `pqtk-probe profile <name>` prints the group list of a profile in OpenSSL syntax. The image needs it so that no group list exists outside `profiles.toml`. | `specs/11-shared-probe.md` |
| IMG-R24 | New. Stdout carries JSON access log lines only; status and errors go to stderr. | `specs/01-pq-proxy-images.md` |
| IMG-R25 | New. `PQTK_FALLBACK_GROUPS` changes the fallback tier only; the image refuses a group that is not a known classical group. | `specs/01-pq-proxy-images.md` |

Design text with no requirement change:

- Spec 11: the `--timeout SECONDS` flag (PRB-R10); the group order inside a mode; the JSON shape of a `check` result; the probe still checks the handshake signature when chain validation is off.
- Spec 11: the `interim` certificate text now cites the advisory, not press quotes.
- Spec 01: startup step 1 names `pqtk-probe profile` and the character check on variables; the log can carry `time`, `method`, `path`, and `status`, and never a query string.
- Plan: section 3 lists the three new IDs; M0.1 is marked done.

### M0.1: the NSA advisory

I read the PDF (seven pages, PP-26-4956, version 1.0). I corrected `specs/00-context.md` sections 1.2 and 1.3 and marked them `P`, with page numbers.
The PDF is in the repository folder. `.gitignore` excludes `*.pdf`.

Differences from the press quotes:

1. **The inventory quote lost its frame.** The PDF says: "particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 …)". The press left out "not approved in CNSA 2.0 or CNSA 1.0". The list is a compliance list. This supports the second reading in section 1.4; it does not disprove the first.
2. **The advisory names no threat.** It has no word about an attack, a broken algorithm, or AI. Its one reason is Executive Order 14412.
3. **Action 2 is "approved crypto profiles", not "PQ key exchange".** The text is: PQC "where available; otherwise configure to the strongest approved classical options". TLS 1.2 with CNSA 1.0 is the stated fallback.
4. **Hybrid is permitted, not recommended.** The hybrid sentence matches the press quote word for word. It is a sub-item under the PQC line, and it starts with "If needing".
5. **The roots quote matches.** The footnote says "2K", not "RSA 2048".
6. **P-521 appears once.** The inventory line accepts it. The CNSA 1.0 table lists P-384 only.
7. **New facts:** the appendix tables (CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512; CNSA 1.0: P-384, RSA and DH at 3072 bits or more, AES-256, SHA-384), and a reference to the Internet-Draft `draft-becker-cnsa2-tls-profile` for TLS 1.3.

Specs that it touches:

- `00-context.md` 1.2, 1.3, 1.4 (one sentence), section 10 (item 12 done; new item 13), section 11.
- Spec 11, `cert_strength: interim`: the source is now primary. No behavior change.
- The `compat` fallback (`secp384r1`) and the `cnsa` cipher rule (AES-256, SHA-384) agree with the advisory. No change.
- **Open for M3.2:** the `cnsa` group list and its order are not checked against `draft-becker-cnsa2-tls-profile`. The advisory puts pure PQC first; the profile puts the hybrid `SecP384r1MLKEM1024` first. I did not read the draft.
- Section 1.1 says that the advisory addresses "owners, operators, and vendors" of NSS. The PDF does not use those words. I did not change section 1.1, because the task named 1.2 and 1.3.

## 6. Differences from the plan, and facts

### Facts that I verified again today (linux/arm64)

| Fact | Result |
|---|---|
| `nginx:mainline` links OpenSSL 3.5.9 and negotiates `X25519MLKEM768` with no setting | True. Digest `6a3df739…`, nginx 1.31.10, same as the test record. |
| The `compat` list needs the `/` separator | True. With `:`, a classical key share got `secp384r1`. With `/`, it got `X25519MLKEM768`. |
| `s_client` prints two formats | True, on 3.5.9 and 4.1.0. |
| `$ssl_curve` logs the name; the log needs a real HTTP request | True. |
| rustls 0.23.47 with aws-lc-rs 1.19.0; `negotiated_key_exchange_group()`; groups through a copy of `default_provider()` | True. `Cargo.lock` has these versions. |
| The static `aarch64` musl build needs no CMake | True. The image build installs no package. The probe image is 5.06 MB. |

### Facts that I did not verify

1. **GitHub Actions.** The workflow never ran. The repository has no push from this session. The `ubuntu-24.04-arm` runner label and the three action SHAs are from the GitHub API, not from a run.
2. **linux/amd64.** I built and tested arm64 only.
3. The rustls API for a per-connection cipher list, and nginx `ssl_ecdh_curve` in a second `server` block. M1 does not use them.
4. **The probe after a HelloRetryRequest.** No M1 test makes the probe do a retry. Spec 11 says it was tested on 2026-12-02; I did not repeat it.
5. A TLS 1.1 client. The OpenSSL 3.5 client cannot offer it.
6. `draft-becker-cnsa2-tls-profile` (see M0.1).
7. The tag `nginx:1.31.10` has a different digest (`a786635f…`) from `nginx:mainline` (`6a3df739…`) today. I did not find out why. The pin uses the `mainline` digest from the test record.

### Differences from the plan

1. **M1.6 uses a replaced template, not a variable.** The plan says "`PQTK_FALLBACK_GROUPS` that removes all hybrid groups through a test override". I did not add a variable that can remove the hybrid groups: it would be a switch in the production image that turns PQ off. The test copies a broken template into the container. `PQTK_FALLBACK_GROUPS` exists, and it cannot touch the hybrid tier.
2. **The `pqtk-profiles` crate exists now.** The plan has it in M2.1. The probe needs the class table for `group_class`, so I made the crate with `compat` only. M2.1 adds data and the alias table; it needs no rewrite.
3. **A new subcommand, `pqtk-probe profile`** (PRB-R19). The entrypoint is a shell script and cannot read TOML.
4. **The probe image is a target in `images/nginx/Dockerfile`** (`--target probe`). The tests need the probe on the Docker network. M3 must move this stage to a shared place.
5. **Two items came early, because they were one line each:** the `compat` limit line at startup (part of IMG-R23) and the `service` field in the log (host name only; no `PQTK_SERVICE`).
6. **The probe JSON is the M1 subset.** It has no certificate field, no `accepts_aes128`, and no `hello_retry`. `check` has no `not_tested` list.
7. **The image has no IPv6 listener and no cipher policy.** The README says so.
8. **`docker compose` does not work on this host.** The Compose plugin is installed by Homebrew but the Docker CLI does not find it. The harness accepts both forms.
9. **The demo `curl` on macOS gets the classical fallback** (section 1). The plan's demo assumed a hybrid group there.
10. **The name constant is partial.** Rust and Python each have one `names` module. Cargo package names, the `PQTK_*` variable names, and the names in the shell script and the nginx template stay as text. M6.6 needs a `grep` for those.
11. **Developer tooling that the plan does not name:** `tools/cargo.sh` runs `cargo` in the pinned container. For `cargo deny`, I downloaded the release binary 0.22.3 inside that container and checked its SHA-256 file.
12. **No top-level `README.md`.** The plan does not ask for one in M1.
13. **Git:** you chose "commit all, then branch". The commit `25aa291` is on `specs-and-phase-1-plan`. `m1-thin-path` starts there.

## 7. What M2 needs from you

1. **Review and commit.** Tell me when to commit the M1 work, and whether M0.1 goes in its own commit.
2. **Run CI once.** Push the branch to GitHub, or tell me to. Until then, "CI is green" is not proven.
3. **Rust on the host.** M2 has many more build cycles. Do you want a host toolchain (`rustup`, pinned by `rust-toolchain.toml`), or do I continue in the container?
4. **Approve the three new requirement IDs:** PRB-R19, IMG-R24, IMG-R25.
5. **Approve the M1.6 method** (difference 1), or tell me that you want the variable.
6. **The self-test gap (note B).** M2.3 builds the preference test. Do you want the image self-test to use it in M2, before M3.1?
7. **`draft-becker-cnsa2-tls-profile`.** May I fetch it from the IETF datatracker before M2.5 builds the `cnsa` check? It can change the `cnsa` group order.
8. **`docker compose`.** One command fixes the plugin on this host: `mkdir -p ~/.docker/cli-plugins && ln -sfn /opt/homebrew/lib/docker/cli-plugins/docker-compose ~/.docker/cli-plugins/docker-compose`. I did not change your Docker config.
9. **amd64.** M2.9 needs an x86_64 runner for the static build. That is GitHub Actions again (item 2).

## 8. After the gate (2026-12-03)

Your answers: commit, push, host toolchain by best practice, IDs and M1.6 method approved, draft fetch approved, self-test to use the preference test.

- **Commit and push.** M1 is commit `1180e8f`. The repository is `0-to-1-Labs/dark-knight` (private). Both branches are pushed.
- **Rust on the host.** `rustup` is installed with the official installer. `rust-toolchain.toml` selects 1.100.1 with `rustfmt` and `clippy`.
- **The CNSA 2.0 TLS draft is read** (`draft-becker-cnsa2-tls-profile-06`). The result is in `specs/00-context.md` section 6.1.
  The draft accepts **pure `MLKEM1024` only**. It excludes every hybrid group, and it requires ML-DSA-87 certificates.
  The `cnsa` profile puts the hybrid `SecP384r1MLKEM1024` first. **You must decide the `cnsa` group order before M2.5.** My recommendation: `MLKEM1024` first, then `SecP384r1MLKEM1024`.
  Then a client that follows the draft gets what the draft requires, and other clients still get a hybrid group. The probe can also prove `MLKEM1024` fully; it cannot offer `SecP384r1MLKEM1024` (PRB-R14).
- **CI is green.** Run 47194139424 on `m1-thin-path`, commit `1180e8f`: `lint`, `unit`, and `e2e` all passed. The `e2e` job ran on the `ubuntu-24.04-arm` runner. This proves the M1.1 test "CI is green" and the M1.7 test "the demo, in CI". It also verifies the three action SHAs and the runner label.
- **The probe builds and passes its tests on macOS arm64** with the host toolchain. This is not the static release build of M2.9.
