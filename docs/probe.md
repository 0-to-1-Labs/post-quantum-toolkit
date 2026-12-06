# The probe: `pqtk-probe`

`pqtk-probe` answers one question: which key exchange did this endpoint negotiate?
It makes a real handshake and reads the result. It does not infer the answer from a list of supported groups.

## Get the probe

| Way | Command |
|---|---|
| Build it with Rust 1.100 | `cargo build --release -p pqtk-probe`. The binary is `target/release/pqtk-probe`. |
| Use the one in a proxy image | `docker compose -f images/nginx/compose.yaml exec pqtk-nginx pqtk-probe ...` |
| Build the probe image | `docker build -f images/Dockerfile --target probe -t pqtk-probe:dev .` |

The probe image holds one static binary and nothing else. It has no trust roots and no `openssl` program.

## Commands

```
pqtk-probe tls <host:port>      Make one TLS handshake and report the negotiated group
pqtk-probe check <host:port>    Compare an endpoint with a profile
pqtk-probe ssh <host:port>      Read the SSH key exchange list and predict the negotiated algorithm
pqtk-probe profile <name>       Print the group list of a profile for a server config
```

Every command takes `--json` (not `profile`) and `--timeout SECONDS` (default 10, from 1 to 600).

## `tls`: what does this endpoint negotiate?

```
pqtk-probe tls 127.0.0.1:8443
```

The output for the `pqtk-nginx` example of [Getting started](getting-started.md):

```
target: 127.0.0.1:8443
mode: default
ok: true
tls_version: 1.3
negotiated_group: X25519MLKEM768
group_class: hybrid
cipher_suite: TLS_AES_256_GCM_SHA384
hello_retry: false
cert_signature_algorithm: ecdsa-with-SHA256 (classical)
cert_key_algorithm: ECDSA P-384 (classical)
cert_key_bits: 384
cert_strength: weak
server_prefers_hybrid: true
  key share X25519: X25519MLKEM768
  key share secp256r1: X25519MLKEM768
  key share secp384r1: X25519MLKEM768
```

`group_class` is `hybrid`, `pq`, or `classical`.

### Modes

`--mode` selects what the client offers. Each mode answers one question.

| Mode | The client offers | The question |
|---|---|---|
| `default` | Hybrid groups first, then PQ groups, then classical groups | What does a modern client get? |
| `pq-only` | Hybrid and PQ groups only | Does the server support PQ at all? |
| `classical-only` | Classical groups only | Does the server refuse classical clients? |

### The preference test

In `default` mode, after a hybrid or PQ result, the probe makes one more handshake per classical group that it can offer: `X25519`, `secp256r1`, `secp384r1`.
In each one, the client lists that classical group first and sends a key share for it only. It also lists the hybrid groups.

- `server_prefers_hybrid: true`: the server selected a hybrid or PQ group in every one.
- `server_prefers_hybrid: false`: the server selected a classical group in one or more. The output names them.

This is the test for [the preference trap](concepts.md#the-preference-trap).

### The certificate fields

The probe reads the leaf certificate. It reports the signature algorithm, the key algorithm, the key size, and `cert_strength` (`pq`, `classical`, or `weak`).
It reports every certificate that the server sent also, leaf first: `cert_chain` holds the signature algorithm and the key algorithm of each one, with its class. `cert_chain_signature_class` is `classical` when one or more signatures in that chain are classical, and `pq` when every signature is PQ. One classical signature makes the chain forgeable by an attacker on that algorithm. A server does not send its root; the probe sees the root only through the signature on the last certificate.
`classical` means a classical certificate with a current key size and hash. It is a compatibility class, not a safe state.
[Certificates](certificates.md) explains the strength.

By default the probe does **not** validate the certificate chain, because its purpose is the key exchange. It accepts every chain.
It still checks the handshake signature, so the server must hold the key of the certificate that it sends.
`--verify-cert` turns validation on.

### Options for `tls` and `check`

| Option | Meaning |
|---|---|
| `--sni NAME` | The server name to send and to check. Default: the target host. |
| `--verify-cert` | Validate the chain and the name. The trust roots come from the system. |
| `--ca-file PATH` | A PEM file with the trust roots for `--verify-cert`. |
| `--signature-class pq` or `classical` | Offer the signature algorithms of one class only. Use it to see which certificate a server with two certificates sends: read `cert_key_algorithm` in the result. |
| `--timeout SECONDS` | The limit for the name lookup, the TCP connection, and the handshake. |
| `--starttls none` | Only `none` works in this version. `smtp` and `postgres` give "not supported yet". |

## `check`: does this endpoint match a profile?

```
pqtk-probe check example.com:443 --profile pq-required
```

`check` makes the handshakes that a profile needs and compares the results with the profile.
`check` has no default profile: you name it.
The first line is `PASS` or `FAIL`. Each policy failure is one plain sentence:

```
FAIL: 127.0.0.1:8443 against the profile pq-required
failure: the server completed the classical-only handshake with the group secp384r1 (TLS 1.3); a classical handshake is not permitted by the profile pq-required
```

### What `check` tests

```mermaid
flowchart TD
    m["Main handshake<br/>a modern client, with the cipher suites of the profile"] --> r1{"Result?"}
    r1 -- "A hybrid or PQ group" --> pref["Preference test<br/>one handshake per classical key share"]
    r1 -- "A classical group,<br/>or a TLS alert" --> f1["Exit 1<br/>policy failure"]
    r1 -- "No connection" --> e2["Exit 2<br/>error"]
    pref -- "The server selects<br/>a classical group" --> f1
    pref -- "Hybrid in every one" --> neg["Handshakes that the server must refuse"]
    neg --> r2{"Did the server refuse<br/>each one with a TLS alert?"}
    r2 -- Yes --> pass["Exit 0<br/>pass"]
    r2 -- "One completed" --> f1
    r2 -- "A timeout or a<br/>closed connection" --> e2
```

The diagram is a summary. The rules come from the profile data in `profiles.toml`, not from the profile name.

| Handshake | For which profile | The check fails when |
|---|---|---|
| Main handshake | Every profile | It negotiates a classical group. The server refuses it. The TLS version is below the profile minimum. The preference test gives `false`. |
| Classical groups only | `pq-required`, `cnsa` | The handshake completes. |
| AES-128 only, TLS 1.3 | Every profile | The handshake completes. |
| AES-128 only, TLS 1.2 | `compat` | The handshake completes. |
| Hybrid and PQ groups outside the profile | `cnsa` | The handshake completes. |
| Cipher suites outside the profile | `cnsa` | The handshake completes. |

**A refusal is proof only when the server sends a TLS alert.**
A handshake that must be refused and that ends another way (a timeout, a closed connection) proves nothing. The exit code is then 2, not 0.

### Options for `check`

| Option | Meaning |
|---|---|
| `--profile NAME` | `pq-required`, `compat`, or `cnsa`. Required. `compat` is an explicit choice for old clients. |
| `--allow-aes128-tls13` | Report an AES-128 handshake in TLS 1.3 as a finding, not a failure. For servers that cannot refuse it (Caddy, Envoy, Traefik). No effect under `cnsa`. |
| `--require-cert classical` or `pq` | Fail when the certificate is weaker than this. Without it, a `weak` certificate is a finding. |
| `--cross-check` | Test the groups that this probe cannot offer with a local `openssl s_client`. |
| `--openssl PATH` | The `openssl` program for `--cross-check`. Default: `openssl` on `PATH`. |

### `not_tested` and the cross-check

The probe uses one TLS library, rustls. It can offer these groups:
`X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `MLKEM1024`, `X25519`, `secp256r1`, `secp384r1`.

It cannot offer `SecP384r1MLKEM1024`, `secp521r1`, `X448`, or a finite-field group.
Every `check` result lists those groups under `not_tested`. The probe never reports a pass for a group that it did not test.

`--cross-check` closes the gap with a second tool. The probe runs a local `openssl s_client` once per missing group and adds the results.
The `openssl` program must be OpenSSL 3.5 or later. If it is missing, older, or not OpenSSL, the probe exits with code 2 and says why. It never skips in silence.
The proxy images hold the probe and OpenSSL 3.5, so `--cross-check` works there.

## `ssh`: what does this SSH server offer?

```
pqtk-probe ssh example.com:22 --json
```

```json
{
  "schema": 1,
  "target": "example.com:22",
  "protocol": "ssh",
  "ok": true,
  "server_version": "SSH-2.0-OpenSSH_10.3",
  "kex_algorithms": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"],
  "host_key_algorithms": ["ecdsa-sha2-nistp256", "ssh-ed25519"],
  "host_key_classes": ["classical", "classical"],
  "host_key_pq_offered": false,
  "client": "OpenSSH 10.3",
  "predicted_kex": "mlkem768x25519-sha256",
  "predicted_kex_class": "hybrid",
  "error": null,
  "duration_ms": 12
}
```

The probe reads the server's key exchange list. It does not complete the key exchange, and it does not log in.
`predicted_kex` is the algorithm that a default OpenSSH 10.3 client negotiates: the first client algorithm that the server also lists.

**It is a prediction.** A user with another client, or with a changed `KexAlgorithms` setting, can get another algorithm.
The project tested the prediction against a real `ssh -vv` for OpenSSH 8.8, 9.9, and 10.3.

The probe also gives each host key algorithm a class.

- `host_key_classes` holds one class per algorithm, in the order of `host_key_algorithms`: `hybrid`, `classical`, or `unknown`.
  `hybrid` is `ssh-mldsa44-ed25519` and its certificate form. `unknown` is a name that the table in `profiles.toml` does not hold.
- `host_key_pq_offered` is `true` when the server offers a host key algorithm of the class `hybrid`.
  It says what the server offers, not which key a client uses.

The text output has the same fields:

```
host_key_algorithms: ecdsa-sha2-nistp256,ssh-ed25519
host_key_classes: classical,classical
host_key_pq_offered: false
```

When `host_key_pq_offered` is `false`, every host key of the server is classical. An attacker who can attack the signature algorithm can forge such a host key. See [SSH](ssh.md).

`ssh` has no profile check in this version. The exit code is 0 when the probe read the list, and 2 when it did not.

## `profile`: print a group list

`profile` makes no connection. It prints the lists of a profile from `profiles.toml`, in the syntax of a server.
The images use it to render their config, so no group list exists outside `profiles.toml`.

| Command | Output |
|---|---|
| `pqtk-probe profile compat` | `X25519MLKEM768:SecP256r1MLKEM768/secp384r1` |
| `pqtk-probe profile compat --server caddy` | `x25519mlkem768:secp384r1` |
| `pqtk-probe profile compat --server envoy` | `X25519MLKEM768:P-384` |
| `pqtk-probe profile cnsa` | `MLKEM1024/SecP384r1MLKEM1024` |
| `pqtk-probe profile pq-required --first-tier` | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024` |
| `pqtk-probe profile compat --syntax ciphers-tls13` | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` |

`--server` takes `nginx`, `haproxy`, `caddy`, or `envoy`. `--syntax` takes `groups`, `ciphers-tls13`, `ciphers-tls12`, `min-tls`, or `classical`.
`--fallback-groups LIST` replaces the fallback tier.

The command refuses when the server cannot apply the profile. The exit code is then 64:

```
$ pqtk-probe profile cnsa --server caddy
pqtk-probe: refused: the server caddy cannot limit the TLS 1.3 cipher suites, and the profile cnsa permits no AES-128 suite
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Pass. For `tls` and `ssh`: the probe got a result. |
| `1` | Policy failure. The endpoint does not match the profile. |
| `2` | Connection or protocol error. The probe could not prove the result. |
| `64` | Usage error. |

A policy failure takes priority: when a result has a failure and an error, the exit code is 1.

## JSON output

`--json` prints one JSON document. It matches the schema in [`schemas/probe-result-v1.schema.json`](../schemas/probe-result-v1.schema.json).
The schema is strict: every field is required, and no other field is permitted. The field `schema` holds the version.

A TLS result:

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
  "cert_chain": [
    {"signature_algorithm": "ecdsa-with-SHA384", "signature_class": "classical", "key_algorithm": "ECDSA P-384", "key_bits": 384, "key_class": "classical"}
  ],
  "cert_chain_signature_class": "classical",
  "error": null,
  "duration_ms": 41
}
```

(The lists are shortened.) A `check` result has `profile`, `pass`, `failures`, `findings`, `error`, `accepts_aes128`, `not_tested`, `note`, `cross_check`, and `handshakes`.
`handshakes` holds one TLS result per handshake that the check made.

## Use it in CI

The exit code is the contract. A pipeline step fails when the endpoint does not match the profile:

```
pqtk-probe check staging.example.com:443 --profile pq-required --json > probe-result.json
```

Keep `probe-result.json` as evidence. It names each handshake, each alert, and each group that was not tested.
To fail on a `weak` certificate also, add `--require-cert classical`. A pass with this flag does not mean that the certificate is safe: a `classical` certificate is a classical certificate.

## Limits of the probe

- It uses one client library. It cannot offer `SecP384r1MLKEM1024`, `secp521r1`, `X448`, or a finite-field group. Use `--cross-check`.
- It cannot offer a TLS 1.2 suite with RSA key exchange, or a CBC suite. So `check` cannot prove that a server refuses them.
- Under `cnsa` it proves `MLKEM1024` only. A pass is not a compliance claim.
- It proves the endpoint that it connects to. A load balancer in front of your server is a different endpoint. Run the probe from outside also.
- The SSH result is a prediction for one client. The host key fields say what the server offers, not which key a client uses.
- It supports TLS and SSH only. It has no STARTTLS (SMTP, PostgreSQL) in this version.
- It makes outbound connections only to the target that you name. It writes no key material to disk.
