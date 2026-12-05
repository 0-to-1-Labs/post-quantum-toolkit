# How to read PQTK results

## Contents

- [Group names and classes](#group-names-and-classes)
- [A TLS result](#a-tls-result)
- [A check result](#a-check-result)
- [An SSH result](#an-ssh-result)
- [Certificate strength](#certificate-strength)
- [Startup lines of a proxy image](#startup-lines-of-a-proxy-image)
- [Writing a verdict](#writing-a-verdict)

## Group names and classes

| Group | Class | Notes |
|---|---|---|
| `X25519MLKEM768` | hybrid | The web default. Browsers and OpenSSL 3.5 offer it. |
| `SecP256r1MLKEM768` | hybrid | For environments that require a NIST curve. |
| `SecP384r1MLKEM1024` | hybrid | The nearest hybrid to CNSA 2.0. The probe cannot offer it. |
| `MLKEM768`, `MLKEM1024` | pq | Pure ML-KEM, no classical part. |
| `X25519`, `secp256r1`, `secp384r1`, `secp521r1` | classical | No protection against an attack on classical key exchange. Every classical group has the same standing. |

Aliases in logs: `P-256` and `prime256v1` are `secp256r1`; `P-384` is `secp384r1`; `P-521` is `secp521r1`. The match ignores case.

A hybrid group is safe because of its PQ part only. Do not present the classical part as a second line of defense.
A hybrid result is "protected against recorded traffic". A classical result is "not protected".

## A TLS result

`pqtk-probe tls <host:port> --json` prints one document. The fields that carry the answer:

| Field | Read it as |
|---|---|
| `ok` | The handshake completed. `false` with an `alert` is a refusal by the server. `false` with no `alert` is no result. |
| `negotiated_group` | **The answer.** The group of this real handshake. |
| `group_class` | `hybrid`, `pq`, or `classical`. |
| `tls_version`, `cipher_suite` | What the connection used. |
| `hello_retry` | `true` when the server asked for another key share. Normal with the tier syntax; not a problem. |
| `alert` | The TLS alert name when the server refused. |
| `preference.server_prefers_hybrid` | `true`: the server chose a hybrid group for every classical key share. `false`: it chose a classical group for some; `classical_groups` names them. `null`: not run, or one handshake failed. |
| `cert_signature_algorithm`, `cert_key_algorithm`, `cert_key_bits` | The leaf certificate. |
| `cert_signature_class`, `cert_key_class` | `classical` or `pq`, for the signature and for the key. These are not `cert_strength`. |
| `cert_strength` | `pq`, `classical`, or `weak`. See below. |
| `cert_chain` | Every certificate that the server sent, leaf first: the signature and key algorithm of each one, with its class. The root is not in it. |
| `cert_chain_signature_class` | `classical` when one or more signatures in the sent chain are classical; `pq` when every one is PQ; `null` when unknown. A PQ leaf under a classical issuing CA is `classical`. |
| `error` | The reason, when there is no result. |

The probe does not validate the certificate chain unless `--verify-cert` is set. Do not report "the certificate is valid" from a default run.

## A check result

`pqtk-probe check ... --json` adds:

| Field | Read it as |
|---|---|
| `pass` | The endpoint matches the profile, for everything the probe could test. |
| `failures` | One plain sentence per policy failure. Quote them to the user. |
| `findings` | Facts that do not fail the check: a weak certificate, AES-128 accepted with the waiver flag. Report them. |
| `accepts_aes128` | `true` when a handshake with only AES-128 suites completed. |
| `not_tested` | Groups the probe could not offer. A pass does not cover them. Always pass this on. |
| `note` | For `cnsa`: a pass is not a compliance claim. Pass it on. |
| `cross_check` | Results from a local `openssl`, when `--cross-check` was used. `null` otherwise. |
| `handshakes` | One TLS result per handshake the check made. |

What a pass means, and what it does not:

| It means | It does not mean |
|---|---|
| A modern client got a hybrid or PQ group, in a real handshake. | Every client gets one. Under `compat`, an old client gets a classical group, and that connection is not protected. |
| The server prefers hybrid for each classical key share the probe can send. | The server refuses every weak option. See `not_tested`. |
| The server refused what the profile forbids, with a TLS alert. | The certificate is safe. An attacker who can attack its signature algorithm can forge a classical certificate. |
| The endpoint the probe reached matches the profile. | Every hop behind or in front of it does. |

A refusal counts only with a TLS alert. A timeout or a closed connection proves nothing, and the exit code is 2.

## An SSH result

`pqtk-probe ssh <host:port> --json`:

| Field | Read it as |
|---|---|
| `server_version` | The banner, for example `SSH-2.0-OpenSSH_10.3`. |
| `kex_algorithms` | The server's key exchange list, as sent. |
| `host_key_algorithms` | The server's host key algorithm list, as sent. |
| `host_key_classes` | One class per host key algorithm, in the same order: `hybrid`, `classical`, or `unknown`. `hybrid` is `ssh-mldsa44-ed25519` and its certificate form. `unknown` is a name that the probe's table does not hold. |
| `host_key_pq_offered` | `true` when the server offers a host key algorithm of the class `hybrid`. It says what the server offers, not which key a client uses. |
| `predicted_kex` | What a default OpenSSH 10.3 client negotiates: the first client algorithm the server also lists. |
| `predicted_kex_class` | `hybrid` or `classical`. `null` when there is no common algorithm. |

Hybrid SSH algorithms: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`.

It is a **prediction**. The probe does not complete the key exchange. In SSH the client's order decides, so a user with an older client, or a changed `KexAlgorithms`, can get another result.
Say "a default OpenSSH 10.3 client would negotiate ...", not "this server uses ...".

The text output has the same facts: `host_key_algorithms: ...`, `host_key_classes: ...`, `host_key_pq_offered: true|false`, and `predicted_kex: <name> (<class>), for the client <client>`.

Read the host key fields as a second answer, apart from the key exchange:

- `host_key_pq_offered: false`: every host key is classical. An attacker who can attack the signature algorithm can forge such a host key. A hybrid key exchange does not change that.
- `host_key_pq_offered: true`: the server offers `ssh-mldsa44-ed25519`. Say "the server offers a PQ host key type", not "clients use it". A client can still select a classical host key.
- Every classical host key type has the same standing. Do not rank Ed25519 below RSA 3072 or ECDSA P-384.

## Certificate strength

| Value | Certificate |
|---|---|
| `pq` | The key and the signature are ML-DSA or SLH-DSA. Possible only with a private CA today. |
| `classical` | A classical certificate with a current key size and hash: RSA 3072 bits or more, or ECDSA P-384 or P-521, with a SHA-384 or SHA-512 signature. A compatibility class, not a safe state. |
| `weak` | A classical key or hash that is weak against the attacks of today: RSA 2048, ECDSA P-256, Ed25519, or a SHA-256 signature. |

The value is the weaker of the key and the signature on the certificate. An RSA 4096 key with a SHA-256 signature is `weak`.

`weak` is a finding, not a failure: most public certificates are `weak`, because public CAs issue them by default.
The action is: ask the CA for ECDSA P-384 with a SHA-384 signature, which gives `classical`. No public CA can give `pq`.
Present that action as a compatibility choice only. `classical` and `weak` are both classical certificates: an attacker who can attack the signature algorithm forges a `classical` certificate as well as a `weak` one.
`check --require-cert classical` (or `pq`) makes a weaker certificate a failure.
Read both parts before you advise: a P-384 key with an `ecdsa-with-SHA256` signature is `weak` because of the signature only.
For a self-signed or private-CA certificate there is no CA to ask: the user makes it again with a SHA-384 signature (`openssl req ... -sha384`).

Keep the two risks apart when you explain it: the key exchange protects recorded traffic; the certificate protects identity at the time of the connection. A classical certificate does not undo a hybrid key exchange for recorded traffic.
It is still the weakest part of the connection: PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live.

## Startup lines of a proxy image

```
pqtk-nginx: self-test PASS: nginx/1.31.10, OpenSSL 3.5.9, profile compat, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
pqtk-nginx: limit: classical fallback is ON (secp384r1): these connections have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.
pqtk-nginx: limit: the certificate is weak (key: RSA, 2048 bits; signature: sha256WithRSAEncryption). See docs/certificates.md.
```

- This example is a container that the user set to `compat`. The default profile is `pq-required`; it prints no fallback line.
- `self-test PASS` is the result of real handshakes against the local listener.
- Each `limit:` line names one thing the image does not protect. They are not errors. Show them to the user.
- `pqtk-caddy` and `pqtk-envoy` also print a limit for AES-128 in TLS 1.3. No setting changes it.

## Writing a verdict

When `pqtk-check` is not installed, write the same kind of verdict from the probe result. One line per topic, with a status:

| Status | Use it when |
|---|---|
| `GOOD` | This part has PQ protection: `group_class` is `hybrid` or `pq`. |
| `NOTE` | A fact the user must know. |
| `EXPECTED` | Not PQ, and the user cannot change it today: a `classical` certificate from a public CA. Reason: no public CA issues PQ certificates, and the certificate is the weakest part of the connection. |
| `ACTION` | The user can change it now: classical clients are accepted (reason: "these connections have no protection against an attack on classical key exchange"), a classical key exchange, a `weak` certificate, `server_prefers_hybrid: false`. |
| `UNKNOWN` | No result. |

Rules that keep it honest: never call a classical certificate on a public site a failure; never mark a `weak` certificate `EXPECTED`; never write `GOOD` for a line you did not test; never write that a classical connection or certificate is protected until a future event.
