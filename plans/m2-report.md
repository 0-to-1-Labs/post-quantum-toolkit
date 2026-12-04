# M2 report: the probe, complete

Date: 2026-12-04. Branch: `m1-thin-path`. All M2 tasks (M2.1 to M2.14) are built and tested.

## 1. Result

| Check | Result |
|---|---|
| Rust tests (`cargo test`) | 105 pass |
| Python tests (`pytest`: unit, e2e, crosscheck) | 190 pass |
| Lint: `cargo fmt`, `cargo clippy -D warnings`, `cargo deny`, `ruff`, `mypy --strict`, `shellcheck`, `hadolint` | pass |
| CI on commit `5b5895c` (M2.9): lint, unit, e2e on arm64, e2e on x86_64, macOS arm64 | pass |
| CI on commit `b71417d` (all M2 code): the same jobs, and `crosscheck` | pass |

Every probe output in the e2e tests is checked against the published JSON Schema.

## 2. Demo, run by me

`pqtk-nginx` under `compat`, checked from a container that holds the probe and OpenSSL 3.5.9:

```
$ pqtk-probe check proxy:8443 --profile compat --cross-check
PASS: proxy:8443 against the profile compat
mode: default
negotiated_group: X25519MLKEM768
group_class: hybrid
cipher_suite: TLS_AES_256_GCM_SHA384
cert_signature_algorithm: ecdsa-with-SHA384 (classical)
cert_key_algorithm: ECDSA P-384 (classical)
cert_strength: interim
server_prefers_hybrid: true
  key share X25519: X25519MLKEM768
  key share secp256r1: X25519MLKEM768
  key share secp384r1: X25519MLKEM768
mode: aes128-tls13
alert: HandshakeFailure
mode: aes128-tls12
alert: HandshakeFailure
accepts_aes128: false
cross_check: OpenSSL 3.5.9
  secp521r1:X25519MLKEM768:SecP256r1MLKEM768: X25519MLKEM768
  X448:X25519MLKEM768:SecP256r1MLKEM768: X25519MLKEM768
  ffdhe2048:X25519MLKEM768:SecP256r1MLKEM768: X25519MLKEM768
  (four more finite-field groups, same result)
exit code: 0
```

(The output is shortened: lines with no value are removed.)

The same server against `pq-required` fails, as it must:

```
$ pqtk-probe check proxy:8443 --profile pq-required
FAIL: proxy:8443 against the profile pq-required
failure: the server completed the classical-only handshake with the group secp384r1 (TLS 1.3); a classical handshake is not permitted by the profile pq-required
not_tested: SecP384r1MLKEM1024, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192, secp521r1
exit code: 1
```

SSH, against OpenSSH 9.9:

```
$ pqtk-probe ssh ssh9:2222
server_version: SSH-2.0-OpenSSH_9.9
kex_algorithms: sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,curve25519-sha256,...
predicted_kex: mlkem768x25519-sha256 (hybrid), for the client OpenSSH 10.3
exit code: 0
```

A real `ssh -vv` from OpenSSH 10.3 against that server prints `kex: algorithm: mlkem768x25519-sha256`.

## 3. Tasks and proof

| Task | Requirement | Test that proves it | Result |
|---|---|---|---|
| M2.1 Profiles, classes, aliases | MON-R14 (data) | `pqtk-profiles` unit tests (32). nginx logs `prime256v1` for `secp256r1`: read from a real access log. | pass |
| M2.2 Modes `pq-only`, `classical-only` | PRB-R2 | `test_probe_modes.py`: nine cells, each with `openssl s_client` as second client | pass |
| M2.3 Preference test, `hello_retry` | PRB-R13 | `test_probe_modes.py`: `/` server passes; `:` server fails; a server with `X25519` as its only classical group fails | pass |
| M2.4 Leaf certificate | PRB-R3 | `test_probe_cert.py`: nine certificates against `openssl x509 -text`, with ML-DSA-65 and ML-DSA-87 | pass |
| M2.5 `check` for all profiles, `not_tested` | PRB-R6, R7, R14, R16, R20 | `test_probe_check.py`: nine servers | pass |
| M2.6 JSON Schema, exit codes | PRB-R5 | `schemas/probe-result-v1.schema.json`; the harness validates every output; a Rust test compares the types with the schema | pass |
| M2.7 `starttls` field | PRB-R9 (design) | Unit: `smtp` and `postgres` give "not supported yet", exit 64 | pass |
| M2.8 SSH | PRB-R4 | `test_probe_ssh.py`: prediction equals real `ssh -vv` for OpenSSH 8.8, 9.9, 10.3 | pass |
| M2.9 Static builds | PRB-R8 | CI: e2e on x86_64 and arm64, `file` says static; macOS job with `tools/smoke.sh` | pass |
| M2.10 pqcscan cross-check job | PRB security reqs | `tests/crosscheck`: both tools agree on six servers and on `pqtk-nginx` | pass |
| M2.11 `--verify-cert`, `--sni` | PRB design | `test_probe_verify.py`: self-signed fails with the flag; a valid chain and name pass | pass |
| M2.12 `--cross-check` | PRB-R15, R16 | `test_probe_cross_check.py`; Rust tests with a fake old `openssl` | pass |
| M2.13 Cipher policy | PRB-R17, IMG-R22 (nginx) | `test_probe_ciphers.py`; `pqtk-nginx` refuses AES-128 in TLS 1.3 and 1.2 | pass |
| M2.14 Certificate strength | PRB-R18 | `test_probe_cert.py`: `--require-cert` for each of nine certificates | pass |

## 4. `crypto-change-review`

I ran the checklist for each crypto task. No open "no". The points that needed thought:

- **No new cryptography.** rustls and aws-lc-rs do every handshake and every signature check. `x509-cert` parses the certificate; the probe verifies nothing itself. The SSH code reads one packet and sends one text line.
- **Hybrid first.** One client list puts a classical group first on purpose: the preference test. It is a test client, not a server setting.
- **Fail closed.** A refusal counts only with a TLS alert. A timeout gives exit code 2, never a pass. Three image tests break the config on purpose (no hybrid group, one tier, no cipher setting); each stops the container with exit code 1.
- **Facts.** Each new fact is tested and dated in the specs: OIDs, OpenSSH lists, `prime256v1`, the `DH, 2048 bits` output, the rustls cipher API.
- **Supply chain.** New crates: `x509-cert`, `rustls-native-certs`. `cargo deny` passes. Test images are pinned by digest; pqcscan is pinned by commit.
- **Claims.** `check --profile cnsa` prints "A pass is not a CNSA 2.0 compliance claim."

## 5. Spec changes

| ID | Change |
|---|---|
| **PRB-R13** (changed) | One handshake per classical group that the probe can offer, not one handshake. Reason: a server whose only classical group is `X25519` ignores a `secp384r1` key share and passes a test that it must fail. A test proves this case. |
| **PRB-R20** (new) | For a profile with `exclusive = true` (`cnsa`), `check` fails when the server completes a handshake with a group or a cipher suite outside the profile. |
| PRB-R3 | Also reports the key algorithm and its class. |
| PRB-R8 | Says what "static" means on macOS. |
| PRB-R15 | Names `X448`; adds the `compat` rule (a preference test with the key share that rustls cannot send). |
| PRB-R17 | The flag covers TLS 1.3 only. |
| PRB-R18 | A `weak` certificate is a finding without the flag. |
| Spec 11, design | New text: preference test, check rules table, alerts as proof, cipher handshakes, certificate fields, signature strength rule (SHA-384 or SHA-512 for `interim`), `--ca-file`, `--openssl`, `--starttls`, SSH result type. |
| Spec 00 | Section 4.2.2: nginx logs `prime256v1`. Section 4.5: OpenSSH table (tested). |
| `profiles.toml` | New data: aliases, `pq-required`, `cnsa`, `exclusive`, `note`, cipher table, `[cert_strength]`, `[ssh]`, and the classical groups `X448` and `ffdhe*`. |

Please review two decisions that I made inside these changes:

1. **Signature strength.** A leaf with a SHA-256 signature is `weak`, even with an RSA 4096 key. CNSA 1.0 names SHA-384. Most public RSA certificates are `weak` under this rule.
2. **`cnsa` refuses ChaCha20-Poly1305.** The profile table says "AES-256-GCM only", so `check` now tests it.

## 6. Differences from the plan, and facts not verified

Differences:

- **M2.13 also changed the nginx image** (part of M3.16). When `check` started to refuse AES-128, the image self-test needed the cipher setting. The image now renders both cipher lists from `profiles.toml`.
- **M2.13 tests use `openssl s_server`**, not Caddy. A server with strict TLS 1.2 and open TLS 1.3 stands in for Caddy. The real Caddy test belongs to M3.
- **M2.8 has no `cargo-fuzz` target.** It needs a nightly toolchain. A unit test feeds the parser every cut and 20000 changed copies of a valid packet instead.
- **M2.8 uses OpenSSH 8.8 and 10.3**, the pinned images that exist. The plan said "8.x" and "10.x".
- **`--verify-cert` has `--ca-file`.** The static image holds no trust roots, so the flag needs a source for them.
- **`check` rules come from profile data**, not from profile names. A new profile needs no new code.
- **One schema file** holds `tls`, `check`, and `ssh` results.

Not verified:

- A TLS 1.2 suite with RSA key exchange or CBC. rustls cannot offer them. One image test proves a CBC refusal with OpenSSL; nothing tests RSA key exchange.
- A preference test with a `secp521r1`, `X448`, or finite-field key share, unless `--cross-check` runs.
- `--verify-cert` with system trust roots. The tests use `--ca-file` only.
- SSH host key classes. The probe reports the list and gives it no class.
- SLH-DSA certificates. The OIDs come from `openssl list`; no test makes such a certificate.
- TLS 1.2 session resumption (the probe makes full handshakes only).
- Windows. No build and no test.

Known limits in the output:

- The text output of a refused handshake prints many empty fields. It is correct but long.
- `pqtk-probe profile cnsa` prints a group list today, in the order of spec 00 section 6. See section 7.

## 7. What I need from you

1. **The `cnsa` group order.** Still open. The draft accepts `MLKEM1024` only; the profile lists `SecP384r1MLKEM1024` first. I recommend `MLKEM1024` first, then `SecP384r1MLKEM1024`. It is one line in `profiles.toml`. M3.2 needs it.
2. **The two decisions in section 5.** Say "ok" or tell me the rule you want.
3. **M3.** The next milestone is the other three images and the profile matrix. Say "go" and I start.

## 8. CI for the last commit

Run 47246220469 on commit `b71417d` passed all six jobs: `lint`, `unit`, `e2e` on arm64, `e2e` on x86_64, `macos`, and `crosscheck`.
This was the first CI run with the SSH tests and the pqcscan job.
