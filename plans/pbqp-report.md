# Report: the planning assumption of 2026-12-04

Date: 2026-12-04. Source of the task: `specs/pbqp-change-prompt.md`. The assumption is in `specs/00-context.md`, section 1.6.
Status: done and pushed. Commits `dc6224d` (specs), `4a25ae7` (code), and `e4f6e26` (docs and the skill).

## 1. User decisions (2026-12-04)

1. The certificate strength class `interim` has the new name `classical`, inside schema version 1.
2. The new order of the remaining work: spec 08 first (`specs/README.md`, "Order of the remaining work").
3. The second channel for the release digest: an offline SLH-DSA key, plus immutable releases and tags.
4. Examples and quick starts use the default profile `pq-required`. A test that needs fallback or TLS 1.2 sets `compat`.

## 2. Requirement IDs

| ID | Change | Reason | Code and test |
|---|---|---|---|
| IMG-R23 | Changed | The fallback line names the connections as not protected, and covers TLS 1.2. | `pqtk-lib.sh`; the profile matrix |
| IMG-R36 | New | The default profile of every image is `pq-required`. | `pqtk-lib.sh`, Compose examples, READMEs; `test_the_default_profile_is_pq_required` |
| IMG-R37 | New | A `DIGESTS` file with an SLH-DSA signature from an offline key. | `tools/release/digests.sh`; `tests/e2e/test_release_digests.py`. The key does not exist yet. |
| IMG-R38 | New | The release text says that the cosign signature can be forged; the digest pin holds. | `pqtk_release.core`, `release-binaries.yml`, `docs/release.md`; `test_release.py` |
| GEN-R19 | New | The generator default is `pq-required`. | `pqtk_config`; `test_config_cli.py` |
| GEN-R20 | New | The `compat` comment names the fallback as not protected. | `pqtk_config.core`; golden files |
| MON-R19 | New | The monitor calls a classical connection "not protected". | `report.rs`, the alert, the dashboard; `test_monitor.py` |
| PRB-R18 | Changed | `cert_strength` has the value `classical` in place of `interim`. | The probe, `profiles.toml`, the schema; `test_probe_cert.py` |
| PRB-R22 | New | The probe gives each SSH host key algorithm a class. | The probe, `profiles.toml`, the schema; `test_probe_ssh.py` with OpenSSH 10.6p2 |
| SSH-R9 | Changed | The target host key type is `ssh-mldsa44-ed25519` where the fleet supports it. | Spec only. Spec 07 has no code yet. |
| SSH-R15, R16, R17 | New | Key classes; the PQ host key; `pq-required` as the default. | Spec only. |
| PKI-R13, R14, R15 | New | An SLH-DSA root as an option; a table column; no "safe because large" text. | Spec only. Spec 08 has no code yet. |
| GDE-R7, GDE-R14 | Changed | No `interim` advice; a classical certificate is the weakest part. | Spec only. Spec 09 has no code yet. |
| GDE-R15, R16 | New | "What to do now" entries; classical acceptance is `ACTION`. | Spec only. |

No requirement is removed.

## 3. Facts verified (read or tested 2026-12-04)

| Fact | Level | Source |
|---|---|---|
| OpenSSH 10.6 enabled the composite key type `ssh-mldsa44-ed25519`; it was experimental in 10.4. No pure ML-DSA and no SLH-DSA type exists. | P | The OpenSSH release notes of 10.4, 10.6, and 10.6p2 |
| OpenSSH 10.6p2 from Alpine edge has that key type; `ssh-keygen -A` makes the host key; a real client completes a key exchange with it; a default client prefers a classical host key. | T | `tests/e2e/test_probe_ssh.py` |
| HQC: no FIPS, no TLS code point, and no support in OpenSSL, AWS-LC, BoringSSL, rustls, or Go. | P | `00-context.md` section 4.8 lists each source |
| SLH-DSA in X.509 is RFC 9909. OpenSSL 3.5 makes the keys and certificates. Go 1.27, rustls, BoringSSL, and AWS-LC do not verify an SLH-DSA certificate signature. | P | `00-context.md` section 4.6 |
| Go verifies ML-DSA certificates from 1.27. step-ca: merged, not released. cert-manager: a design in an alpha release. | P | The Go 1.27 release notes; the project issue and design document |
| No released cosign has a PQ signature. Every key behind a keyless signature is classical. Sigstore plans ML-DSA in a separate stack. | P | Spec 01, "Limits of the signature"; UG-11 |
| `openssl pkeyutl` signs and verifies a file with `SLH-DSA-SHA2-256s` in OpenSSL 3.5.9. A signature has 29,792 bytes. A changed file fails. | T | `tests/e2e/test_release_digests.py` |
| GitHub immutable releases are generally available. Docker Hub has immutable tags. | P | The GitHub and Docker docs |

## 4. Facts not verified

- An OpenSSL client that verifies a chain with an SLH-DSA root in a TLS handshake. Upstream does not state it.
- A Git or GitHub signature with an `ssh-mldsa44-ed25519` key.
- The NIST target date for the HQC standard.
- A PQ plan for GitHub artifact attestations.
- The Docker Hub plan tier for immutable tags. GHCR has no immutable tags: secondary source only.
- The newest OpenSSL version: two sources disagree (4.1.1 and 4.0.3). No text depends on it.

## 5. New entries in `specs/upstream-gaps.md`

- **UG-11:** Sigstore and cosign have no released PQ signature. No patch from this project.
- **UG-12:** GHCR has no immutable tags.

## 6. Not done

- **`docs/` and `skills/pqtk/`:** done on 2026-12-04 in `e4f6e26`, on the user's request. Open there: guide page 10 has no entries yet for JWT, DNSSEC, and software signing (GDE-R15); each one needs a verified outside source.
- **The release key** does not exist. Before the first release: who holds it, `pqtk-release.pub` in the repository, and the second site for its fingerprint (spec 01, open question 6).
- **Immutable releases and immutable tags** are not turned on. They are repository settings.
- **Specs 07, 08, and 09** have new requirements and no code: those specs are not built yet.
- **A second KEM family:** no profile changed. Section 4.8 holds the watch item.
- **`profiles.toml`, the profiles themselves:** not changed. The group lists and the cipher lists are the same; so no handshake proof of a new list was needed. The default moved in the tools, and a test shows the negotiated group for the new default.

## 7. Test runs (linux/arm64, 2026-12-04)

- Rust: 155 passed. `cargo clippy` and `cargo deny check` pass.
- Python unit tests: 203 passed. `ruff`, `mypy --strict`, `shellcheck`, `hadolint`, `actionlint`, and `zizmor` pass.
- The complete end-to-end and cross-check suites: 1,083 passed, 2 failed, 111 skipped. The 2 failures were one cross-check test that expected the group list of `compat` from a default start. After the fix, that test file and the four largest image test files pass together (764 passed).
- The complete suite did not run again after the last two changes: the cross-check fix and the startup note.
- CI: run 47491248773 on commit `d681f89` passed all seven jobs, with the end-to-end suite on linux/amd64 and on linux/arm64. An earlier run failed in `lint`: shellcheck 0.9.0 on the CI runner flagged one line of `tools/release/digests.sh`; `e4f6e26` holds the fix.

## 8. Review (`crypto-change-review`)

- **No new cryptography:** pass. `digests.sh` calls OpenSSL for each step.
- **Policy:** pass. The group lists come from `profiles.toml`. `pq-required` has no classical group. The default fallback of `compat` excludes `X25519` and `secp256r1`.
- **Proof:** pass. With no `PQTK_PROFILE`, both clients negotiate `X25519MLKEM768`, and a classical client and a TLS 1.2 client are refused, on each of the four images and the two FIPS variants.
- **Facts:** pass, with the open items of section 4.
- **Keys:** pass. `keygen` writes the key with mode 600 and does not replace a key. Test keys are made per run.
- **Supply chain:** pass. One new pin: `alpine:edge` by digest, for a test image only. Its OpenSSH package has no version pin; the test asserts the version.
- **Failure and rollback:** one effect to state in the release notes. A user who updates an image and sets no profile now refuses old clients. The startup output names the default and the way back (`PQTK_PROFILE=compat`).
- **Claims:** pass. No user-facing file names the assumption.
