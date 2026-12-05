# Plan: spec 08, Part 2 — the reference CA

Date: 2026-12-05. Status: started on the user's "go" of 2026-12-05. The user decisions of 2026-12-05 are its input (spec 08, Design, Part 2).
Method: the same as Part 1. Spec first, test first, and a fact from a handshake only.

## 1. What Part 2 gives

A scripted setup that makes a two-level PQ hierarchy with OpenSSL 3.5, and the docs that go with it.
A team can read it, run it, and serve its certificates from the four proxy images.
It is a reference. It is not a CA product, and the docs say so.

## 2. Scope

| In | Not in, and why |
|---|---|
| The OpenSSL backend: one POSIX shell script, `pki/pqtk-ca.sh`. | step-ca: ML-DSA is merged and not released (P, 2026-12-04). The plan records the status only. |
| The SLH-DSA root option with a cross-signed issuing CA. | AWS Private CA with Terraform (PKI-R10): it needs an AWS account for the test. It is a later task, with a question to the user. |
| Revocation with a CRL. The key ceremony document. | A hardware security module. The docs name the interface only. |
| | The dual chain and the cutover plan (Part 3). Kubernetes (Part 4). |

## 3. Decisions of this plan

1. **The script is POSIX shell, not Python.** The root machine is offline. A shell script needs `openssl` only; a Python tool needs `uv` and packages on that machine. The spec header changes to name it.
2. **The script writes no cryptography.** Each key, request, certificate, and CRL comes from an `openssl` command.
3. **The script fails closed.** It stops when `openssl` is older than 3.5, when an algorithm is not known to it, when a file exists already, and when a DNS name has a character that is not permitted. A leaf lifetime over 7 days gives a `limit:` line; it is not an error.
4. **The root key has a passphrase by default.** The script reads it from a file (`--passfile`). `--no-passphrase` is an explicit choice. OpenSSL encrypts the key file (PKCS #8, AES-256). The issuing CA key has no passphrase by default, because it signs with no person present; the docs say what that means.
5. **The root signs a request only.** The issuing CA key is made on the online machine. Only the request goes to the root machine, and only certificates come back. So the two keys are never on one machine in the documented flow.

## 4. The interface

```
pqtk-ca.sh init-root     --dir ROOT    [--algorithm ML-DSA-87] [--days 3650] [--name TEXT] --passfile FILE
pqtk-ca.sh init-issuing  --dir ISSUING [--algorithm ML-DSA-65] [--name TEXT]      # writes issuing.csr
pqtk-ca.sh sign-issuing  --dir ROOT --csr FILE --out FILE [--days 365] --passfile FILE
pqtk-ca.sh install-issuing --dir ISSUING --cert FILE --root FILE [--cert FILE --root FILE]
pqtk-ca.sh issue         --dir ISSUING --dns NAME [--dns NAME] --out DIR [--days 7] [--algorithm ML-DSA-65] [--key-form seed-only]
pqtk-ca.sh revoke        --dir ISSUING --cert FILE
pqtk-ca.sh crl           --dir ISSUING --out FILE [--days 7]
```

`--profile cnsa` sets ML-DSA-87 at each level (PKI-R12). An SLH-DSA root is a second `init-root` with `--algorithm SLH-DSA-SHA2-128s`; `install-issuing` with two certificates makes the cross-signed form, with the SLH-DSA certificate first (PKI-R13).
`issue` writes `tls.key`, `tls.crt` (the leaf, then the CA certificates in the order that a server sends), and `roots.crt`.

## 5. Tasks

| Task | Covers | Test that proves it |
|---|---|---|
| P2.1 Spec changes: the interface, the file layout, the decisions of section 3, new requirement IDs. | PKI-R3 | Spec review. |
| P2.2 `init-root`, `init-issuing`, `sign-issuing`, `install-issuing`, `issue`. | PKI-R3, PKI-R17, Validation 1 and 2 | e2e: the script makes the hierarchy; each of the four images serves the leaf; a client that trusts the root only passes; a client with another root fails. |
| P2.3 Fail closed, and the file permissions. | New IDs, the security requirements | e2e: an old `openssl`, an existing directory, a bad DNS name, and an unknown algorithm each give a non-zero exit with a reason. No key file is readable by another user. No key text is in the output. |
| P2.4 Lifetimes and renewal: a leaf has 7 days by default; `issue` again gives a new certificate, and the proxy serves it after a reload. | PKI-R4 | e2e with `pqtk-nginx`: the serial number of the served certificate changes. |
| P2.5 Parameter sets and `--profile cnsa`. | PKI-R12 | e2e: the probe reports ML-DSA-87 for each certificate of the chain. |
| P2.6 The SLH-DSA root option, cross-signed, with `SLH-DSA-SHA2-128s`. The client matrix with that root. | PKI-R13, PKI-R14 | e2e: the Part 1 clients against the cross-signed chain; results go to `pki-matrix.toml`. |
| P2.7 `revoke` and `crl`. | PKI-R9 | e2e: `openssl verify -crl_check` fails for a revoked leaf and passes for another one. |
| P2.8 Docs: the setup, the key ceremony, revocation, the limits. `crypto-change-review`. | PKI-R8, PKI-R9, PKI-R15 | The unit tests of the docs; the review list. |

**Gate after P2.2 and after P2.8: report to the user.**

## 5.1 Progress

| Task | State |
|---|---|
| P2.1 | Done. New IDs: PKI-R19 to PKI-R23. |
| P2.2 | Done. `pki/pqtk-ca.sh`; 16 tests in `tests/e2e/test_pki_ca.py`. Each of the four images serves a leaf of the script; a client with the root only passes, and a client with another root fails. |
| P2.3 | Done. 11 fail-closed cases, an old OpenSSL, the file modes, and `install-issuing` checks. |
| P2.4 | Done for the lifetime and the reload. The script has no scheduler: PKI-R4 "automated renewal" is open. |
| P2.5 | Done. The probe reports ML-DSA-87 at each level with `--profile cnsa`. |
| P2.6 | Done. Four server rows and eight client rows with the chain `cross-signed` in `pki-matrix.toml`. A limit found: Bouncy Castle with both roots (spec 08, open question 13). |
| P2.7 | Done. `revoke` and `crl` at both levels. |
| P2.8 | Done. `docs/private-pki.md` has the setup, the key ceremony, revocation, and the limits. |

## 6. Facts to verify in Part 2

1. `openssl ca` signs with an ML-DSA and with an SLH-DSA CA key, and makes a CRL with each. Answered: yes (T, 2026-12-05, OpenSSL 3.5.9).
2. OpenSSL writes an ML-DSA and an SLH-DSA private key with a passphrase, and reads it again. Answered: yes (T, 2026-12-05).
3. The Part 1 clients with an `SLH-DSA-SHA2-128s` root in the cross-signed form. Answered (T, 2026-12-05): OpenSSL clients and rustls pass with both roots; Bouncy Castle is stable with the ML-DSA root only.
4. HAProxy, Caddy, and Envoy serve the cross-signed chain (spec 08, open question 7). Answered: yes, and nginx also (T, 2026-12-05).

A fact that fails here goes to the user before the next task.
