# M4 report: the config generator

Date: 2026-12-04. Branch: `m1-thin-path`. All M4 tasks (M4.1 to M4.11) are built and tested.

## 1. Result

| Check | Result |
|---|---|
| Rust tests (`cargo test`) | 114 pass |
| Python tests (`pytest`: unit, e2e, crosscheck) | 858 pass, 67 skip (a skip is a matrix row that does not apply to that image) |
| Of these: generator unit tests, with sockets disabled | 111 pass |
| Lint: `ruff`, `mypy --strict`, `shellcheck`, `hadolint` | pass |
| CI | See section 8. |

## 2. Demo, run by me

```
$ uv run pqtk-config generate --server haproxy --server-version 3.4.9 --tls-lib openssl --tls-lib-version 3.5.9 --profile pq-required
# pqtk-config 0.1.0, profile pq-required, data 2026-12-04.
# For HAProxy 3.4.9 with openssl 3.5.9.
# Put these lines in the `global` section.
    ssl-default-bind-options ssl-min-ver TLSv1.3
    ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
# The negotiated group of each connection: add this to the `log-format` of the frontend.
#     %[ssl_fc_curve]
pqtk-config: verify the result: pqtk-probe check <host:port> --profile pq-required

$ uv run pqtk-config generate --server nginx --server-version 1.24.0 --tls-lib openssl --tls-lib-version 3.0.13 --profile compat
pqtk-config: refused: openssl 3.0.13 has no hybrid group. nginx needs openssl >=3.5.0 for post-quantum key exchange. Upgrade openssl first.
exit code: 1

$ uv run pqtk-config generate --server caddy --server-version 2.11.9 --tls-lib go --tls-lib-version 1.27.3 --profile cnsa
pqtk-config: refused: Caddy cannot limit the TLS 1.3 cipher suites, and the profile cnsa permits no AES-128 suite
exit code: 1
```

The tool also runs from the built wheel, outside the repository; the wheel carries both data files.

## 3. Tasks and proof

| Task | Requirement | Test that proves it | Result |
|---|---|---|---|
| M4.1 `support.toml`, loader | GEN-R3 | Unit: an entry with no source, no date, or no confidence is refused. Six entries, all `tested`. | pass |
| M4.2 Version ranges, refusal, "not verified" | GEN-R2 | Unit: 12 range cases. nginx with OpenSSL 3.0.13 is refused and the message names `>=3.5.0`. OpenSSL 3.5.2 gives the fragment with "not verified". | pass |
| M4.3 `generate()`, renderers, tiers, omission, full format, ciphers | GEN-R1, R9, R12, R13, R14, R15, R17 | Golden files: 6 servers x 3 profiles, and 2 full configs (`tests/golden/config/`). | pass |
| M4.4 Command line | GEN-R4, GEN-R8 | CLI tests: exit codes 0, 1, and 64; JSON against `schemas/config-fragment-v1.schema.json`; the 90-day warning with a fixed date. | pass |
| M4.5 The real test | GEN-R6, R7, R13, R15, R17 | `test_config_real.py`: 8 official images x 3 profiles. Each config passes the server's own check and `pqtk-probe check`. Envoy and Traefik start from the full output alone. | pass |
| M4.6 `detect` | GEN-R5 | `test_config_detect.py`: the version commands run in six official images; the result equals the known versions. | pass |
| M4.7 No network | GEN-R10 | Every unit test runs with sockets disabled (`pytest-socket`). | pass |
| M4.8 Two open facts | Open questions 1, 2 | Handshake tests by hand; see section 5. | done |
| M4.9 One source for the lists | GEN-R18 (new) | The generator output equals `pqtk-probe profile --server` for four servers and three profiles. The rendered config of `pqtk-nginx` holds the lines of the fragment. | pass |
| M4.10 Matrix page | Design | `docs/support-matrix.html`; a unit test fails when the page differs from the data. | pass |
| M4.11 `detect --ssh` | GEN-R16 | A real OpenSSH server with nginx: the result equals a local run. A host that starts with `-` is refused. The user's `known_hosts` file does not change. | pass |

## 4. `crypto-change-review`

No open "no".

- **No new cryptography.** The tool prints text. It makes no handshake.
- **Policy.** The lists come from `profiles.toml`. A unit test searches each fragment for TLS 1.0, TLS 1.1, AES-128, CBC, and export suites. `pq-required` has no classical group. OpenSSL servers keep the `/` between tiers.
- **Proof.** Each of the 21 configs that the tool can make runs in a real server, with the probe and with `openssl s_client` as the second client. A classical-only client fails under `pq-required` and `cnsa`.
- **Facts.** Each entry has a source and a date. The two minimum versions come from primary sources, read on 2026-12-04, with the sentence quoted in `support.toml`.
- **Keys.** `detect --ssh` stores no credential and adds no `ssh` option, except `-F` on request. The test key is made per run.
- **Supply chain.** One new development dependency: `pytest-socket`. Two new pinned test images: `httpd` and `traefik`.
- **Claims.** `docs/config-generator.md` states the limits. Each `compat` fragment says in a comment that the fallback is on.

## 5. Facts found

| Fact (T, 2026-12-04) | Effect |
|---|---|
| nginx ignores `ssl_ecdh_curve` in a `server` block that is not the default server of its listen socket. It prints no warning. | The fragment comment says: use the `http` block. Recorded as upstream gap UG-10. |
| Traefik applies a named TLS option only to a client that sends a server name from a `Host` rule. | The fragment uses the option name `default`. |
| Traefik accepts AES-128 in TLS 1.3, like Caddy and Envoy. It rejects `MLKEM1024`. | The tool warns, and refuses `cnsa` for Traefik. |
| Apache httpd limits both cipher lists with `SSLCipherSuite`. | Apache gets all three profiles. |

## 6. Spec changes, differences, and facts not verified

Spec changes:

| ID | Change |
|---|---|
| **GEN-R18** (new) | The lists of a fragment equal the lists of `pqtk-probe profile --server`. |
| GEN-R16 | `--ssh-config FILE`. |
| GEN-R17 | Names the Apache and Traefik directives; `cnsa` is refused where TLS 1.3 ciphers have no setting. |
| Spec 02, data model | `groups` is a table from the canonical name to the server's spelling. A `requires` entry can have `minimum`. Three cases for a version. Exit codes. |
| Spec 02, open questions | Both are answered. |

Differences from the plan:

- **The command is `uv run pqtk-config`.** The plan had `uvx --from ./python`. The repository has one Python project, with two packages.
- **The images do not import `pqtk_config`.** They render through `pqtk-probe profile`, as before. Tests prove that the two give the same lists (GEN-R18). One program in the image is better than a Python runtime in each image.
- **`detect` in the image tests** runs each version command in a new container. The official images have no Python.
- **A version below the tested range gives the fragment with a warning**, not a refusal. Only a library below a known minimum is refused.
- **GEN-R11** (a scheduled job that tests the matrix again) is not in the M4 task list. It is not built.

Not verified:

- A server or library version below the tested range. The tool says "not verified" for it.
- The Envoy and Traefik fragments by themselves. The test loads the full configs, which hold the same lines.
- Apache httpd with one virtual host that has other values.
- `detect` on a host with a server from a distribution package, except nginx on Alpine (the SSH test).
- BoringSSL has no known minimum version here; the tool accepts every value for it.

## 7. What I need from you

1. **"Not verified" gives a fragment with a warning.** Say "ok", or tell me to refuse instead.
2. **M5.** The next milestone is the fallback monitor. Say "go" and I start.

Other files appeared in the repository while I worked: `README.md`, `docs/README.md`, and `docs/assets/`. I did not make them, and I did not commit them.

## 8. CI

Run 47287499143 on commit `c6e2dae` passed all six jobs: `lint`, `unit`, `e2e` on arm64, `e2e` on x86_64, `macos`, and `crosscheck`.

## 9. The rename (2026-12-04)

The project is now Post Quantum Toolkit. After the run above, every name changed in the tracked files: `dk-` to `pqtk-`, `DK_` to `PQTK_`, the Python packages to `pqtk_harness` and `pqtk_config`, the crates to `pqtk-probe`, `pqtk-probe-core`, and `pqtk-profiles`, and the image paths to `/usr/share/pqtk`, `/etc/pqtk`, and `/tmp/pqtk`.
This report was written before the rename; its commands now show the new names. The local suite passes with the new names: 858 Python tests and 114 Rust tests.

Not changed: the repository name `0-to-1-Labs/dark-knight`, which is in the `$id` of the three JSON schemas, and the documentation files of the other session, which are not committed.
