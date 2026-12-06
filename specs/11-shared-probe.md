# 11 — Shared probe library and CLI

Prefix: `PRB`. Language: Rust. Phase: 1. Depends on: none.

## Problem

Every tool in this project must answer one question: which key exchange did this endpoint negotiate?
Without one shared answer, each tool writes its own check and the checks disagree.

## Users

- Other tools in this project (specs 01, 03, 05, 07, 09, 10).
- An engineer who wants a one-line check from a terminal or a CI job.

## Goals

- Make a real TLS or SSH handshake and report the negotiated algorithm.
- Give the same result as a library call, a CLI, and a JSON document.
- Ship as one static binary with no runtime dependency.

## Non-goals

- A full scanner or inventory tool. pqcscan and others do that.
- Vulnerability detection.
- Any protocol other than TLS and SSH in version 1.

## Existing work

pqcscan (Rust, BSD-2-Clause) scans TLS and SSH for PQ support. Evaluated on 2026-12-02 by a source read at commit `fc74c82` and a container run:

1. It has no library API. It is a binary crate, and it is not on crates.io.
2. It reports the groups a server *supports*, not the *negotiated* group. It hand-builds a ClientHello with one group and an empty key share, and it completes no handshake.
3. Its JSON has no schema and no schema version. An open pull request changes field semantics.

**Decision: build new** with rustls. The core need is the one thing pqcscan does not do, and a patch for it is a rewrite of its TLS core.
Use pqcscan as an independent cross-check in tests: it lists supported groups with a different implementation. Pin it by commit.
Small upstream fixes are in `upstream-gaps.md`, UG-7.

## Design

### Components

- `pqtk-probe-core` (library crate): handshake logic and result types.
- `pqtk-probe` (binary crate): the CLI.

### TLS method

Use rustls with the aws-lc-rs provider. Tested on 2026-12-02 with rustls 0.23.47 and aws-lc-rs 1.19.0.
Set the group list per connection: copy `default_provider()`, set `kx_groups`, and call `ClientConfig::builder_with_provider`.
Build the client configuration per probe mode:

| Mode | Client offers | Question it answers |
|---|---|---|
| `default` | Hybrid groups first, then classical | What does a modern client get? |
| `pq-only` | Hybrid and PQ groups only | Does the server support PQ at all? |
| `classical-only` | Classical groups only | Does the server refuse classical clients? |

Within a mode, the order is: hybrid groups, then pure PQ groups, then classical groups. The class of each group comes from `profiles.toml`.

Read the negotiated group from the completed handshake with `negotiated_key_exchange_group()`. Do not infer it from the server's supported list.
The call gives the group for TLS 1.3 and for TLS 1.2, and it gives the final group after a HelloRetryRequest (tested).
The result also carries `hello_retry: true|false` from `handshake_kind()`.

### Preference test

A server can list a hybrid group and still give a classical handshake to a client that offers both (`00-context.md` section 4.2.1).
The preference test proves the server's choice. It runs in `default` mode, after a first handshake that negotiated a hybrid or PQ group.

- The probe makes one more handshake per classical group that it can offer: `X25519`, `secp256r1`, `secp384r1`.
- In each handshake the client lists that classical group first, then the hybrid groups, then the PQ groups. It lists no other classical group. rustls sends a key share for the first group only.
- One fixed classical group is not enough. A server whose only classical group is `X25519` ignores a `secp384r1` key share and passes a test that it must fail.
- `server_prefers_hybrid` is `true` when every such handshake negotiates a hybrid or PQ group. It is `false` when one or more negotiate the classical group; `classical_groups` names them.
- When one of these handshakes does not complete, the value is `null` and `error` gives the reason. A `check` then exits with code 2; it does not pass.
- When the first handshake negotiated a classical group or did not complete, the probe does not run the test. `preference` is `null`.

Each of these handshakes is a TLS result with `mode: "classical-key-share"` and `key_share: "<group>"`. The mode is internal; `--mode` does not accept it.

Groups the probe can offer (tested): `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `MLKEM1024`, `X25519`, `secp256r1`, `secp384r1`.
The probe cannot offer `SecP384r1MLKEM1024`, `secp521r1`, or finite-field groups. rustls does not ship them, and upstream closed the pull request for `SecP384r1MLKEM1024` (`upstream-gaps.md`, UG-8).
Consequences:
- `check --profile cnsa` proves `MLKEM1024` only. It reports `SecP384r1MLKEM1024` as "not tested by this probe" and says so in the JSON. It does not report a pass for that group.
- `classical-only` mode cannot detect a server that accepts only `secp521r1` or finite-field groups. `--cross-check` covers this (PRB-R15). Without the flag, the result says so in `not_tested`.
- The probe reads the leaf certificate with `peer_certificates()`. It carries its own OID table for signature algorithm names, because the parser crates do not name ML-DSA.
The probe does not validate the certificate chain by default, because its purpose is the key exchange.
A `--verify-cert` flag turns validation on (see "CLI").
With validation off, the probe accepts every certificate chain. It still checks the handshake signature through rustls, so the server must hold the key of the certificate that it sends.

### SSH method

Open a TCP connection, exchange version strings, and read the server `KEXINIT` packet.
Report the server's key exchange list and host key algorithm list.
Compute the algorithm a default OpenSSH client would negotiate: the first client algorithm that the server also lists.
Do not complete the key exchange or authenticate.

The probe sends its identification line only. It sends no `KEXINIT` packet.
The client list is data: `profiles.toml`, section `[ssh]`, holds the default list of OpenSSH 10.3 (`00-context.md` section 4.5) and the names of the hybrid algorithms.
The result is a prediction, and the field names say so. Tested on 2026-12-03: the prediction equals the `kex: algorithm:` line of a real `ssh -vv` against OpenSSH 8.8, 9.9, and 10.3.
A user with another client, or with a changed `KexAlgorithms` setting, can get another algorithm.

```json
{
  "schema": 1,
  "target": "example.com:22",
  "protocol": "ssh",
  "ok": true,
  "server_version": "SSH-2.0-OpenSSH_10.3",
  "kex_algorithms": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"],
  "host_key_algorithms": ["ecdsa-sha2-nistp256", "ssh-ed25519"],
  "client": "OpenSSH 10.3",
  "predicted_kex": "mlkem768x25519-sha256",
  "predicted_kex_class": "hybrid",
  "error": null,
  "duration_ms": 12
}
```

The lists are as the server sent them. `predicted_kex_class` is `hybrid` or `classical`; it is `null` when the lists have no common algorithm.
Limits of the parser: one identification line of 255 bytes at most, 64 lines before it at most, and one packet of 35000 bytes at most. A name-list that is not printable ASCII is an error.
The exit code is 0 when the probe read the packet, and 2 when it did not. `ssh` has no profile check in this version.
Not done: a `cargo-fuzz` target. A unit test feeds the parser every cut and 20000 changed copies of a valid packet; it must not panic.

### Result type

```json
{
  "schema": 1,
  "target": "example.com:443",
  "protocol": "tls",
  "mode": "default",
  "ok": true,
  "tls_version": "1.3",
  "negotiated_group": "X25519MLKEM768",
  "group_class": "hybrid",
  "cipher_suite": "TLS_AES_256_GCM_SHA384",
  "hello_retry": false,
  "alert": null,
  "offered_groups": ["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768", "MLKEM1024", "X25519", "secp256r1", "secp384r1"],
  "offered_ciphers": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"],
  "key_share": null,
  "preference": {
    "server_prefers_hybrid": true,
    "classical_groups": [],
    "error": null,
    "handshakes": []
  },
  "cert_signature_algorithm": "ecdsa-with-SHA384",
  "cert_signature_class": "classical",
  "cert_key_algorithm": "ECDSA P-384",
  "cert_key_bits": 384,
  "cert_key_class": "classical",
  "cert_strength": "classical",
  "error": null,
  "duration_ms": 41
}
```

`group_class` is one of `hybrid`, `pq`, `classical`. The mapping from group name to class lives in `profiles.toml`.

**The chain (new 2026-12-04, PRB-R23; plan `pki-part-1.md`, task P1.3).** Two more fields describe every certificate that the server sent, leaf first:

```json
  "cert_chain": [
    {"signature_algorithm": "ML-DSA-65", "signature_class": "pq", "key_algorithm": "ML-DSA-65", "key_bits": null, "key_class": "pq"},
    {"signature_algorithm": "SLH-DSA-SHA2-256s", "signature_class": "pq", "key_algorithm": "ML-DSA-65", "key_bits": null, "key_class": "pq"}
  ],
  "cert_chain_signature_class": "pq",
```

`cert_chain_signature_class` is `classical` when one or more signatures in the sent chain are classical, `pq` when every signature is PQ, and `null` when the server sent no certificate or a signature has no class and none is classical.
One classical signature makes the whole chain forgeable by an attacker on that algorithm, so the weakest link decides.
Limits: a server does not send its root. The probe sees the root only through the signature on the last certificate that the server sent. The field describes what the server sent; it does not prove that a client trusts that chain.
The text output prints one line per certificate: `cert_chain[0]: signature ML-DSA-65 (pq), key ML-DSA-65 (pq)`.
The first entry repeats the leaf fields below; those fields stay, for the tools that read them.

The `cert_` fields describe the leaf certificate. `cert_signature_algorithm` is the algorithm of the signature on it; `cert_key_algorithm` is the algorithm of its key.
`cert_signature_class` and `cert_key_class` are `classical` or `pq`. They are `null` for an OID that the probe's table does not hold; the algorithm field then holds the dotted OID.
`cert_key_bits` has a value for RSA and ECDSA keys only.
The names are the OpenSSL names. Tested on 2026-12-03 against `openssl x509 -text` (OpenSSL 3.5.9) for ECDSA P-256 and P-384, RSA 2048 and 3072, Ed25519, ML-DSA-65, and ML-DSA-87.
The parser is the `x509-cert` crate (RustCrypto). The probe completes a handshake with an ML-DSA certificate (T): rustls with aws-lc-rs checks the ML-DSA handshake signature.

`preference` is the result of the preference test. Its `handshakes` list holds one TLS result per classical key share (shortened to `[]` in the example).
`key_share` is `null` except in those handshakes.

`cert_strength` is one of:
- `pq`: ML-DSA or SLH-DSA key and signature.
- `classical`: a classical certificate with a current key size and hash. It is a compatibility class, not a safe state (`00-context.md` section 1.6). Before 2026-12-04 the name was `interim`; the user changed it, because that name suggested safety. RSA 3072 bits or more, or ECDSA P-384 or P-521. RSA 3072 and P-384 are the CNSA 1.0 choice in the NSA advisory (`00-context.md` sections 1.2 and 1.3). P-521 is in the advisory's inventory line only, not in its CNSA 1.0 table.
- `weak`: everything else, for example RSA 2048, ECDSA P-256, Ed25519.
The value uses the weaker of the leaf key and the leaf signature. The thresholds live in `profiles.toml` (`[cert_strength]`), because the facts can change. The keys are `rsa_classical_min_bits`, `ecdsa_classical_curves`, and `classical_signatures` (new names, 2026-12-04).
The signature on the leaf has its own strength (decided 2026-12-03): `pq` for ML-DSA or SLH-DSA; `classical` for RSA or ECDSA with SHA-384 or SHA-512, the CNSA 1.0 hash; `weak` for everything else, for example SHA-256.
So an RSA 4096 leaf with a `sha256WithRSAEncryption` signature is `weak`. The probe does not read the issuer's key size; the signature algorithm is all that the leaf shows.
An algorithm that the probe's table does not hold is `weak`.
`weak` means weak against the attacks of today. `classical` and `weak` are both classical algorithms: an attacker who can attack the signature algorithm forges either one. `weak` is a finding, not a failure: public CAs issue such certificates by default. `check --require-cert classical|pq` makes it a failure.
With `--require-cert`, a handshake in which the probe read no certificate is a failure also.

Cipher check. The cipher lists come from `profiles.toml`. `tls` offers every suite that rustls has. `check` does this:

- Its normal handshakes offer only the profile's cipher suites. A server with no suite of the profile refuses the main handshake, and the check fails.
- Mode `aes128-tls13`: one handshake with TLS 1.3 only and `TLS_AES_128_GCM_SHA256` only.
- Mode `aes128-tls12`: one handshake with TLS 1.2 only and the two ECDHE AES-128-GCM suites. Only for a profile with minimum TLS 1.2 (`compat`).
- Mode `outside-ciphers`: only for a profile with `exclusive = true` (`cnsa`). One handshake with the other suites that are not in the profile (ChaCha20-Poly1305).
- The server must refuse each of these with an alert. A completed handshake is a policy failure. `accepts_aes128` is `true` when an AES-128 handshake completed.
- `--allow-aes128-tls13` turns a completed `aes128-tls13` handshake into a finding: the result keeps `accepts_aes128: true`, the sentence goes to `findings`, and `pass` does not change. The flag does not cover TLS 1.2. It has no effect for a profile with `aes128_waiver = false` (`cnsa`).

The flag exists because Caddy and Envoy cannot refuse AES-128 in TLS 1.3 (`00-context.md` section 4.2.4).
The rustls API is tested (2026-12-03): set `cipher_suites` in the copy of the provider, and the versions with `with_protocol_versions`.
The probe cannot offer a TLS 1.2 suite with RSA key exchange or a CBC suite; rustls has none. So `check` cannot prove that a server refuses them. `--cross-check` is the place for that test.

### CLI

```
pqtk-probe tls <host:port> [--mode default|pq-only|classical-only] [--json] [common options]
pqtk-probe ssh <host:port> [--json] [--timeout SECONDS]
pqtk-probe check <host:port> --profile compat|pq-required|cnsa [--json] [--cross-check [--openssl PATH]] [--allow-aes128-tls13] [--require-cert classical|pq] [common options]
common options: [--sni NAME] [--verify-cert [--ca-file PATH]] [--signature-class pq|classical] [--timeout SECONDS] [--starttls none]
pqtk-probe profile <name> [--server nginx|haproxy|caddy|envoy] [--syntax groups|ciphers-tls13|ciphers-tls12|min-tls|classical] [--first-tier] [--fallback-groups LIST]
```

`check` runs the handshakes a profile needs and compares the results with the profile.
Its JSON result has `profile`, `pass`, `failures` (one plain sentence per policy failure), `findings`, `error`, `accepts_aes128`, `not_tested`, `note`, and `handshakes` (one TLS result per handshake that it made).

The rules come from the profile data in `profiles.toml`, not from the profile name:

| Profile property | Handshake | The check fails when |
|---|---|---|
| Every profile | Main handshake: `default` mode | It negotiates a classical group, or a group with no class. The server refuses it. The TLS version is below the profile minimum. The preference test gives `false`. |
| No classical group in the profile (`pq-required`, `cnsa`) | `classical-only` mode | The handshake completes (PRB-R6). |
| `exclusive = true` (`cnsa`) | Main handshake offers only the profile's groups (mode `profile-groups`), in place of `default` | As for the main handshake. It has no preference test, because the client offers no classical group. |
| `exclusive = true` (`cnsa`) | Mode `outside-profile`: the hybrid and PQ groups that are not in the profile | The handshake completes (PRB-R20). |

A refusal is proof only when the server sends a TLS alert. The TLS result carries the alert name in `alert`.
A handshake that must be refused and that ends another way (a timeout, a closed connection) proves nothing: `check` gives exit code 2.
When the server refuses the main handshake with an alert, `check` gives exit code 1. When the main handshake does not reach the server, `check` gives exit code 2 and makes no more handshakes.
A policy failure takes priority: when a result has both a failure and an error, the exit code is 1.

`note` holds the profile's `note` from `profiles.toml`, or `null`. For `cnsa` it says that a pass is not a compliance claim. The text output prints it.
`not_tested` holds every group of the profile, and every classical group in `profiles.toml`, that the probe cannot offer.
Each TLS result carries `offered_groups`, the client group list in order.

`--sni` sets the server name that the probe sends and, with `--verify-cert`, checks. The default is the target host.
`--signature-class` limits the signature algorithms that the probe offers for the handshake signature: `pq` is ML-DSA-44, -65, and -87; `classical` is every other one that rustls has. A server with two certificates then sends the one of that class, and the certificate fields of the result show it. The option does not limit the algorithms of chain validation. The result has no field for the option. (New 2026-12-05, PRB-R24.)
`--verify-cert` validates the chain and the name with rustls and webpki. The trust roots come from the system (the `rustls-native-certs` crate), or from the PEM file of `--ca-file`.
With no trust root, `--verify-cert` is an error (exit code 2). The static probe image holds no trust roots; use `--ca-file` there.
A certificate that fails validation gives exit code 2 in `tls` and in `check`.

`--starttls` takes `none` only in this version. `smtp` and `postgres` are known names: the probe answers "not supported yet" with exit code 64 (PRB-R9).
The JSON output matches `schemas/probe-result-v1.schema.json` (PRB-R5). The schema is strict: every field is required, and no other field is permitted.

`--timeout` sets the limit of PRB-R10 in seconds, from 1 to 600. The limit applies to the name lookup, to the TCP connection, and to the TLS handshake as a whole.

`profile` makes no connection. It prints the group list of a profile from the embedded `profiles.toml`, in the syntax of a server.
The images use it to render their config, so that no group list exists outside `profiles.toml`.
The `openssl` syntax puts `:` between groups and `/` between tiers (`00-context.md` section 4.2.1).
`--syntax openssl-ciphersuites` prints the TLS 1.3 cipher suites of the profile, and `--syntax openssl-ciphers` prints its TLS 1.2 suites by OpenSSL name; both put `:` between names.
`--fallback-groups` replaces the fallback tier. Groups are separated by `:`. An empty value removes the tier.
The command refuses a name that is not in `profiles.toml` and a group that is not classical. It exits with code 64 and prints nothing on stdout.

Every `check` result lists the groups the probe cannot offer under `not_tested`, in text and in JSON.
`--cross-check` closes that gap with a second tool: the probe runs a local `openssl s_client` (OpenSSL 3.5 or later) once per missing group and adds the results.
The probe finds `openssl` on `PATH` or through `--openssl PATH`. If the binary is missing, older than 3.5, or not OpenSSL (LibreSSL, for example), `--cross-check` exits with code 2 and says why; it never skips in silence.
The probe tests the tool before it makes a handshake. In that case it prints the reason on stderr and no JSON.
The probe passes the target to `openssl` as arguments, never through a shell. Each run has the `--timeout` limit.

One `s_client` handshake per group in `not_tested`. The rule depends on the group and the profile:

| Group | Profile | Client list | The check fails when |
|---|---|---|---|
| Classical | No classical group in the profile | The group alone | The handshake completes (PRB-R15). |
| Classical | `compat` | The group first, then the profile's hybrid groups | The server selects the classical group: the preference test of PRB-R13 for a key share that rustls cannot send. |
| A group of the profile | Any | The group alone | Never. The result reports whether the server has the group. |

A refusal is proof only with a TLS alert, as for the probe's own handshakes. A handshake with no proof keeps its group in `not_tested` and gives exit code 2.
The JSON field `cross_check` holds the tool version and the handshakes. It is `null` without the flag.
OpenSSL prints a finite-field group as `Peer Temp Key: DH, 2048 bits` (T, 2026-12-03); the probe maps it to `ffdhe2048`.
The static probe image holds no `openssl`. The proxy images hold the probe and OpenSSL 3.5, so `--cross-check` works there.
Not done: a cross-check for TLS 1.2 suites with RSA key exchange or CBC.

Exit codes: `0` pass, `1` policy failure, `2` connection or protocol error, `64` usage error.

## Requirements

- **PRB-R1** The probe reports the negotiated TLS group from a completed handshake.
- **PRB-R2** The probe supports the three modes in the table above.
- **PRB-R3** The probe reports the leaf certificate signature algorithm and its class, and the leaf key algorithm and its class.
- **PRB-R4** The probe reports the SSH server key exchange list and the predicted negotiated algorithm.
- **PRB-R5** `--json` output matches a published JSON Schema. The schema has a version field.
- **PRB-R6** `check --profile pq-required` fails when a `classical-only` handshake succeeds.
- **PRB-R7** `check --profile compat` fails when a `default` handshake negotiates a classical group.
- **PRB-R8** The binary is static and runs on Linux x86_64, Linux arm64, and macOS arm64. On macOS, "static" means that it links only libraries that are part of macOS; macOS has no fully static binaries.
- **PRB-R9** The probe supports STARTTLS for SMTP and PostgreSQL in a later version. Design the target type to allow it.
- **PRB-R10** A timeout applies to every network step. Default: 10 seconds.
- **PRB-R11** The library has no `unsafe` code of its own.
- **PRB-R12** The Python tools call the CLI with `--json`. No PyO3 bindings in version 1. (Decided 2026-12-02: one static binary is simpler to ship and to pin than a wheel per platform, and the JSON schema is already the contract.)
- **PRB-R13** The `default` mode makes one more handshake per classical group that the probe can offer. Each sends a key share for that classical group only and also lists the hybrid groups. The probe reports whether the server selects a hybrid or PQ group in every one. `check --profile compat` fails when it does not. This is the test for IMG-R18. (Changed 2026-12-03: one handshake per classical group, not one handshake.)
- **PRB-R14** `check --profile cnsa` never reports a pass for a group that the probe cannot offer. It lists each such group as not tested.
- **PRB-R15** `check --cross-check` tests each group in `not_tested` with a local `openssl s_client` and merges the results. Under `pq-required` and `cnsa`, the check fails when a classical group that only the cross-check can offer (`secp521r1`, `X448`, a finite-field group) completes a handshake. Under `compat`, it fails when the server selects such a group for a client that also offers the hybrid groups.
- **PRB-R16** Every `check` result carries a `not_tested` list. It is empty only when the probe, with or without the cross-check, offered every group that the profile decision needs.
- **PRB-R17** `check` fails when the server completes a handshake with a client that offers only AES-128 cipher suites. `--allow-aes128-tls13` reports it as a finding under `compat` and `pq-required`, for TLS 1.3 only. Under `cnsa` it always fails.
- **PRB-R18** The probe reports the leaf certificate key algorithm, key size, and `cert_strength`. `check --require-cert classical|pq` fails on a weaker certificate. Without the flag, `check` reports a `weak` certificate as a finding. (Changed 2026-12-04: the class `interim` is now `classical`. The value means "classical, with a current key size and hash"; it does not mean safe.)
- **PRB-R21** `pqtk-probe cert <file>` reads the first certificate of a PEM file and prints its signature algorithm, key algorithm, key size, and strength, with the same names and rules as the `tls` command. It makes no connection and validates no chain. Exit code 2 when the file has no certificate. The proxy images use it to put the certificate signature algorithm in each access log line. (Added 2026-12-04; text output only.)
- **PRB-R20** `check` fails for a profile with `exclusive = true` when the server completes a handshake with a hybrid or PQ group, or with a cipher suite, that is not in the profile. (Added 2026-12-03.)
- **PRB-R22** (New 2026-12-04.) `pqtk-probe ssh` gives each server host key algorithm a class: `hybrid` for `ssh-mldsa44-ed25519` and its certificate form, `classical` for every other known name, `unknown` for a name that the table does not hold. The table lives in `profiles.toml`, `[ssh]`. The JSON result has a field with the classes and a field that says whether the server offers a host key type that is not classical. An e2e test runs against OpenSSH 10.6 or later.
- **PRB-R23** (New 2026-12-04.) The TLS result holds `cert_chain`: the signature algorithm, key algorithm, key size, and classes of each certificate that the server sent, leaf first. It holds `cert_chain_signature_class`: the weakest signature class of that chain. An e2e test runs against a classical chain, an ML-DSA chain, and a chain under an SLH-DSA root.
- **PRB-R24** (New 2026-12-05.) With `--signature-class pq`, the probe offers ML-DSA signature algorithms only; with `classical`, no ML-DSA algorithm. A server that has a certificate of one class only refuses the handshake of the other class.
- **PRB-R19** `pqtk-probe profile <name>` prints the group list of the profile in OpenSSL syntax, with `/` between tiers. `--fallback-groups` changes the fallback tier only. The command refuses a fallback group that is not a known classical group.
  `--server <name>` prints each list in the spelling of that server, from the `[servers]` table in `profiles.toml`. It omits a group that the server does not support. A server with no tuple syntax gets `:` between all groups.
  With `--server`, the command exits with code 64 and prints the reason in three cases: the server supports no group of the first tier; the fallback override names a group that the server does not support; the server cannot limit the TLS 1.3 cipher suites and the profile has `aes128_waiver = false`.
  `--first-tier` prints the first tier only. The images use it for the backend hop.
  `--syntax min-tls` prints the minimum TLS version of the profile. `--syntax classical` prints the classical groups in the list, by canonical name; the images use it for the fallback limit line.
  The syntax names `openssl`, `openssl-ciphersuites`, and `openssl-ciphers` stay as aliases of `groups`, `ciphers-tls13`, and `ciphers-tls12`.

## Security requirements

- The probe makes outbound connections only to the target the user names.
- With `--cross-check`, the probe runs one external program, `openssl`, with an argument vector. It runs no other program.
- The probe writes no key material to disk.
- Output never includes session secrets.
- `cargo deny` runs in CI and blocks known-vulnerable dependencies.

## Validation

- Integration tests start local servers with known configurations:
  hybrid-only, classical-only, and mixed. Use the images from spec 01 once they exist; use `openssl s_server` before that.
- Each test asserts the exact `negotiated_group`.
- Cross-check results against `openssl s_client` from OpenSSL 3.5 for the same servers.
- SSH tests run against OpenSSH 8.x, 9.9, and 10.x containers.

## Upstream plan

- Contribute negotiated-group reporting to pqcscan if it lacks it.
- Report rustls gaps (for example, missing group names) upstream.

## Open questions

All four first questions are answered and moved into Design and PRB-R12 (2026-12-02).

1. Should the image self-test for `cnsa` add an `openssl s_client` cross-check for `SecP384r1MLKEM1024`, where the image has OpenSSL? Recommendation: yes, as a test-only step in CI, not in the image.
2. Answered on 2026-12-04 (user) and moved into Design: the class `interim` has the new name `classical`, inside schema version 1. No release has shipped that schema.

## Facts to verify

`00-context.md` section 10, items 5, 6, and 7, are done. Still open:

- The static build for `x86_64-unknown-linux-musl` and for macOS arm64. Only `aarch64-unknown-linux-musl` is tested (static, 4.1 MB, no CMake needed).
- `negotiated_key_exchange_group()` returns `None` for a TLS 1.2 resumption, per the rustls docs. Not tested. The probe makes full handshakes only.
- SSH host key algorithms: a PQ type exists since OpenSSH 10.6 (`ssh-mldsa44-ed25519`; `00-context.md` section 4.5, P). PRB-R22 gives the list a class. Not tested yet: the probe against an OpenSSH 10.6 server.
