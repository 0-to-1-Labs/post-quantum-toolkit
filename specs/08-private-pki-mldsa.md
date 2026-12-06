# 08 — Private PKI with ML-DSA

Prefix: `PKI`. Language: POSIX shell (the reference CA script), Python (tests), Rust (probe additions). Phase: first after Phase 1 (user decision, 2026-12-04; `specs/README.md`, "Order of the remaining work"). Depends on: specs 01, 11.

## Problem

PQ key exchange does not protect authentication. Under `00-context.md` section 1.6, a forged classical certificate is a near-term threat, and a classical certificate is the weakest part of a PQ connection.
Certificates on the public web must stay classical until public CAs can issue PQ certificates. This spec has no fix for the public web and invents none.
Inside an organization the situation is different: the team controls the CA, the servers, and the clients.
Internal mTLS can move to ML-DSA now. This matches NSA action 3. Few teams know how to start, and tool support is uneven.

## Users

- A platform team that runs internal mTLS between services.
- A security team that owns an internal CA.

## Goals

- A reference private PKI that issues ML-DSA certificates, built from existing software.
- A tested path from a classical internal PKI to a PQ one, with both valid during the transition.
- A compatibility table: which servers, clients, and languages accept ML-DSA certificates today.

## Non-goals

- A new CA implementation.
- Public web certificates. Track Merkle Tree Certificates and CA/Browser Forum progress; do not build for them yet.
- Hardware security module integration in version 1. Document the interface.
- Code signing and firmware signing. These can become a later spec.

## Existing work

- OpenSSL 3.5 creates ML-DSA-44, -65, and -87 keys and X.509 certificates (RFC 9881).
- AWS Private CA, Microsoft AD CS, and Infisical issue ML-DSA certificates.
- step-ca: ML-DSA is merged, not released (P, 2026-12-04). cert-manager: a design in 1.22.0-alpha.0, behind a feature gate (P). See `00-context.md` section 4.6.
- HashiCorp Vault PKI has ML-DSA (P). EJBCA has ML-DSA and SLH-DSA CA keys (P).
- Go 1.27 verifies ML-DSA certificates (P). rustls with aws-lc-rs does (T). Neither verifies SLH-DSA.
- Chrome 150 reportedly accepts ML-DSA trust anchors for private PKI.

## Design

### Part 1: Compatibility research (do this first)

Schedule (user decision, 2026-12-04; it replaces the decision of 2026-12-03): Part 1 is the first work after Phase 1. It includes the smallest part of the spec 05 harness that it needs. Parts 2 and 3 follow it directly. Part 4 follows spec 04.
Reason: if classical signatures are at near-term risk, the team must know early how much of a PQ private PKI is possible.
Known input (tested 2026-12-02): rustls 0.23.47 verifies an ML-DSA-65 certificate from OpenSSL 3.5 over TLS 1.3. So `pqtk-probe` can test ML-DSA servers without new upstream work.

Extend the spec 05 harness: serve an ML-DSA certificate chain from a spec 01 image and record which clients complete the handshake.
Extend `pqtk-probe` to report the certificate chain's signature algorithms and to offer ML-DSA signature schemes.
The result decides how much of Parts 2 to 4 is possible today.

**The plan for Part 1 is `plans/pki-part-1.md` (approved 2026-12-04).** Its terms:

| Chain name | Root | Issuing CA | Leaf |
|---|---|---|---|
| `classical` (the control) | ECDSA P-384 | ECDSA P-384 | ECDSA P-384 |
| `mldsa` | ML-DSA-87 | ML-DSA-65 | ML-DSA-65 |
| `slhdsa-root` | SLH-DSA-SHA2-256s | ML-DSA-65 | ML-DSA-65 |

Each chain has three certificates. A server sends the leaf and the issuing CA certificate. A client trusts the root only.
The result of Part 1 is one data file, `pki-matrix.toml`, in the repository root. An entry is one real handshake:

```toml
[[entry]]
role = "server"            # or "client"
name = "pqtk-nginx"
version = "1.31.10"
tls_lib = "OpenSSL 3.5.9"
chain = "mldsa"
result = "pass"            # or "fail"
error = ""                 # the exact error text for a failure
tested = 2026-12-04
```

A test writes the file from the handshake results; no person types an entry. The table in `docs/private-pki.md` equals the file (PKI-R16).
For a server entry, the client is `openssl s_client` with `-verify_return_error` and the root of the chain, and `pqtk-probe` reads the chain also. For a client entry, the server is `pqtk-nginx`, and the server access log is the source of truth, as in spec 05.

### Part 2: Reference CA

A documented, scripted setup with a two-level hierarchy:

- **Root CA:** offline, ML-DSA-87 by default.
  **Option (2026-12-04): an SLH-DSA root.** Reason: SLH-DSA needs hash functions only, so the root does not rest on the lattice assumption (`00-context.md` section 1.6). A root signs seldom, so the large signature (29,792 bytes for `SLH-DSA-SHA2-256s`) and the slow signing cost little.
  The limit: every client must verify the root's SLH-DSA signature on the issuing CA certificate. An OpenSSL 3.5.9 client verifies such a chain in a TLS 1.3 handshake (T, 2026-12-04, a manual test; `00-context.md` section 4.6). Go, rustls, BoringSSL, and AWS-LC cannot verify it today; `pqtk-probe` is a rustls client, so it cannot verify it also (T). So the SLH-DSA root is an option for fleets of OpenSSL-based clients. It is not the default.
  A second cost: the issuing CA certificate carries the root's signature, and the server sends it in each full handshake: 32,010 bytes with `SLH-DSA-SHA2-256s`, against 6,849 bytes with an ML-DSA-87 root (T).
  **The form of the option (user decision, 2026-12-05): a cross-signed issuing CA.** One issuing CA key has a certificate from the SLH-DSA root and a certificate from the ML-DSA root. The server sends the leaf, then the CA certificate of the SLH-DSA root, then the CA certificate of the ML-DSA root. Each client trusts the root that it can verify.
  Tested on one nginx listener (T, 2026-12-05; `tests/e2e/test_pki_dual.py`): an OpenSSL client that trusts the SLH-DSA root passes, and a rustls client that trusts the ML-DSA root passes. The limit: an OpenSSL client that trusts the ML-DSA root only fails, because OpenSSL takes the first CA certificate of the list. So the order of the CA certificates is part of the design, and the docs state it.
  **The default parameter set of the option (user decision, 2026-12-05): `SLH-DSA-SHA2-128s`.** Reason: an `SLH-DSA-SHA2-256s` root gives a certificate message of 37,624 bytes, and Bouncy Castle refuses a message over 32,768 bytes (T). With `SLH-DSA-SHA2-128s`, the issuing CA certificate has 10,085 bytes (T, `docs/pki-sizes.md`). `SLH-DSA-SHA2-128s` is security category 1 (FIPS 205); the docs say so, and they name `SLH-DSA-SHA2-256s` as a setting with the Java limit. Tested with that root (T, 2026-12-05; `tests/e2e/test_pki_ca.py`, `tests/e2e/test_pki_clients.py`): each of the four images serves the cross-signed chain. With both roots trusted, curl, Python, and Node.js (OpenSSL 3.5.9) and the probe (rustls) pass. Go 1.27.4 and Java with default settings fail against nginx, as with every ML-DSA chain (UG-14, UG-16).
  **A limit found in Part 2:** a Java client with Bouncy Castle 1.87 and the signature schemes property passes with the ML-DSA root only (6 of 6 new CAs). With both roots it passed with 1 of 6 CAs; the result is fixed for one CA. The failure text: "Signature algorithm 'SLH-DSA-SHA2-128S' not permitted with given parameters and issuer public key". The cause is not checked (inference: the client takes one of the two CA certificates, and it cannot use the one from the SLH-DSA root). So the docs rule is: give a client the root that it can verify, and give both roots to OpenSSL clients only.
- **Issuing CA:** online, ML-DSA-65 by default, short-lived leaf certificates.
- **Leaf key form (user decision, 2026-12-05):** the scripts write each ML-DSA leaf key in the seed-only form by default (`openssl pkey -provparam ml-dsa.output_formats=seed-only`). It is the one form that all four proxies read (T): Caddy and Envoy refuse the default form of OpenSSL. An option writes the default form of OpenSSL, for other software.

Three backends:
1. OpenSSL 3.5 command line, for learning and for small teams. **This is the first backend; the plan is `plans/pki-part-2.md` (2026-12-05).**
2. step-ca or another open source CA, if it supports ML-DSA. Not started: step-ca has no release with ML-DSA (P, 2026-12-04).
3. AWS Private CA through Terraform, for teams that prefer a managed CA. Not started: the test needs an AWS account.

#### The OpenSSL backend: `pki/pqtk-ca.sh`

One POSIX shell script. Reason for shell: the root machine is offline, and a shell script needs `openssl` only.
Each key, request, certificate, and CRL comes from an `openssl` command (`genpkey`, `req`, `ca`). `openssl ca` signs and makes a CRL with an ML-DSA key and with an SLH-DSA key, and OpenSSL writes both key types with a passphrase (T, 2026-12-05, OpenSSL 3.5.9).

```
pqtk-ca.sh init-root       --dir DIR [--algorithm ML-DSA-87] [--days 3650] [--name TEXT] (--passfile FILE | --no-passphrase)
pqtk-ca.sh init-issuing    --dir DIR [--algorithm ML-DSA-65] [--name TEXT]
pqtk-ca.sh sign-issuing    --dir ROOT_DIR --csr FILE --out FILE [--days 365] [--passfile FILE]
pqtk-ca.sh install-issuing --dir DIR --cert FILE --root FILE [--cert FILE --root FILE]
pqtk-ca.sh issue           --dir DIR --dns NAME [--dns NAME]... --out DIR [--days 7] [--algorithm ML-DSA-65] [--key-form seed-only|openssl]
pqtk-ca.sh revoke          --dir DIR --cert FILE [--passfile FILE]
pqtk-ca.sh crl             --dir DIR --out FILE [--days 7] [--passfile FILE]
```

| Rule | Detail |
|---|---|
| Algorithms | A leaf and an issuing CA: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. A root: those, and `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-256s`. The script makes no classical key. |
| `--profile cnsa` | On `init-root`, `init-issuing`, and `issue`: ML-DSA-87, and any other `--algorithm` is refused (PKI-R12). |
| The flow | `init-root` runs on the offline machine. `init-issuing` runs on the online machine and writes `ca.csr`. Only the request goes to the root machine; `sign-issuing` writes the certificate; only certificates come back. `install-issuing` verifies each certificate against its root and against the key of the directory. |
| The cross-signed form | A second `init-root` with an SLH-DSA algorithm, a second `sign-issuing`, and `install-issuing` with two `--cert` and `--root` pairs. The script puts the certificate with the SLH-DSA signature first (PKI-R13). |
| Files of a CA directory | `ca.key` (mode 0400), `ca.crt`, `ca.cnf`, `db/` (the `openssl ca` database). The issuing directory has also `ca.csr`, `chain.crt` (the CA certificates in the order that a server sends), and `roots.crt`. |
| Files of `issue` | `tls.key` (mode 0400), `tls.crt` (the leaf, then `chain.crt`), `roots.crt`. A leaf has the DNS names, `CA:FALSE`, the key usage `digitalSignature`, and the extended key usages `serverAuth` and `clientAuth`. |
| The root passphrase | `init-root` needs `--passfile` or `--no-passphrase`. With a passphrase, OpenSSL encrypts the key file (PKCS #8, AES-256). The issuing CA key has no passphrase: it signs with no person present. The docs state that limit. |
| Lifetimes | Root 3,650 days, issuing CA 365 days, leaf 7 days, CRL 7 days. Each is a setting. A leaf lifetime over 7 days gives a `limit:` line. |
| Fail closed | The script stops with a non-zero exit and one reason line when: `openssl` is older than 3.5 or is not OpenSSL; an algorithm is not in the list; a target exists already; a DNS name has a character outside letters, digits, `.`, `-`, and a leading `*.`; a certificate does not verify at `install-issuing`. |

### Part 3: Dual-chain transition

During migration a server must serve old and new clients. Options to test and document:

1. **Two certificates on one listener.** The server selects by the client's `signature_algorithms`. **This is the way of the reference design for services with Go or Java clients (user decision, 2026-12-05).** Go 1.27.4 fails with an ML-DSA-only chain from nginx or HAProxy, and Java fails with default settings (UG-14, UG-16); with a second, classical certificate on the listener, those clients connect again (T for Go). The limit, which the docs state: such a connection has a classical certificate, so it has no protection against a forged classical certificate.
   Tested (T, 2026-12-05; `tests/e2e/test_pki_dual.py`):

   | Proxy | Config form | Client with classical algorithms only | Client with ML-DSA only | Client with both |
   |---|---|---|---|---|
   | nginx 1.31.10 | Two `ssl_certificate` pairs | ECDSA chain | ML-DSA chain | ML-DSA chain |
   | HAProxy 3.3.19 | Two `default-crt` entries on the `bind` line | ECDSA chain | ML-DSA chain | ECDSA chain |
   | Envoy 1.39.6 | Two entries in `tls_certificates` | ECDSA chain | ML-DSA chain | ECDSA chain |
   | Caddy 2.11.9 | Two `tls` directives in the site block | ECDSA chain | ML-DSA chain | The first of the two |

   Each row holds for a client that sends a server name and for one that sends none.
   **HAProxy (cause found 2026-12-05; T, and P from `src/ssl_clienthello.c` at tag `v3.3.19`).** HAProxy selects between certificates in its server name lookup. With two `crt` entries, a client with no server name, or with a name that no certificate has, gets the first entry only; a client with classical algorithms then gets alert 40 when the first entry is the ML-DSA certificate. Two `default-crt` entries remove that limit (T). In the lookup, the order is fixed: the ECDSA certificate when the client offers an ECDSA algorithm, then the RSA one, then a certificate of any other kind. So HAProxy gives the ML-DSA certificate only to a client that offers no ECDSA and no RSA algorithm; no setting changes the order (UG-17). Envoy gives the same result; its cause is not checked.
   **The image settings (user decision, 2026-12-05; spec 01, IMG-R40 to IMG-R42).** `PQTK_SECOND_CERT` and `PQTK_SECOND_KEY` give each of the four images the second certificate. The self-test proves both chains. The log field `tls_cert_sig` is true for each connection on nginx and HAProxy, and absent on Caddy and Envoy (UG-18). The plan is `plans/pki-part-3.md`.
   Envoy needs the PQ certificate first in its list: with the classical one first, it refuses a client that offers ML-DSA only (T). Caddy 2.11.9 takes two `tls` directives in one site block, and gives the first certificate to a client that offers both kinds (T). The entrypoint puts the PQ certificate first in each config.
   The effect for the transition: behind HAProxy or Envoy, a client gets the ML-DSA chain only when it stops its classical offer, or when the server drops the classical certificate. The spec 06 monitor field for the certificate signature shows which chain each connection got.
2. **Two listeners or SNI names.** Simple, with more configuration.
3. **Composite or hybrid certificates.** Standards are unsettled. Record status only.

Trust bundles carry both roots until the classical root is retired.
A written cutover plan covers: add the new root, issue dual, measure with the spec 06 monitor, remove the classical root.

### Part 4: Kubernetes integration

If cert-manager supports ML-DSA, provide an `Issuer` example. If it does not, provide a small external issuer or a CSI-based delivery, and send the feature upstream.

### Interim guidance

Where ML-DSA is not possible, the docs say plainly that no fix exists for that system. RSA 3072 or P-384 roots are a compatibility choice from the NSA advisory. The docs do not call them safe or interim-safe (changed 2026-12-04).

## Requirements

- **PKI-R1** `pqtk-probe` reports the signature algorithm of each certificate in the chain and its class.
- **PKI-R2** A published table lists which servers and clients accept ML-DSA certificate chains, with versions and test dates. (Part 1, 2026-12-05: `pki-matrix.toml` holds 45 results for four servers and eleven clients; the table is in `docs/private-pki.md`.)
- **PKI-R3** A scripted setup creates the two-level hierarchy with the OpenSSL backend. (Part 2, 2026-12-05: `pki/pqtk-ca.sh`; each of the four images serves its certificates.)
- **PKI-R4** Leaf certificates default to a lifetime of 7 days or less, with automated renewal. (Part 2, 2026-12-05: the default is 7 days, and a renewal with a reload is tested. The script has no scheduler; the docs name the step. Automation is open.)
- **PKI-R5** The spec 01 images serve an ML-DSA certificate where the proxy and library support it. (Tested 2026-12-05: each of the four images serves an ML-DSA leaf with its chain, under each of its profiles. Caddy and Envoy need the seed-only form of the private key; the docs give the command.)
- **PKI-R6** The spec 01 images serve a classical and an ML-DSA certificate on one listener where the proxy supports it. (Part 3, 2026-12-05: each of the four images, with `PQTK_SECOND_CERT`; `tests/e2e/test_image_second_cert.py`.)
- **PKI-R7** The docs give a cutover plan with a rollback step at each stage. (Part 3, 2026-12-05: `docs/private-pki.md`, "The cutover plan"; `tests/e2e/test_pki_cutover.py` walks each stage and each rollback with `pqtk-nginx`.)
- **PKI-R8** The root key ceremony is documented, with the root key offline.
- **PKI-R9** Revocation is covered: short lifetimes first, CRL or OCSP where needed.
- **PKI-R10** The Terraform module creates an ML-DSA hierarchy in AWS Private CA.
- **PKI-R11** The docs record handshake size for each ML-DSA parameter set and the effect on latency. (Part 1, 2026-12-05: `docs/pki-sizes.md` has the sizes and a handshake rate per chain type, from `tools/pki_sizes.py`. The effect on a real network path is not measured.)
- **PKI-R12** The parameter sets are settings. A `cnsa` option uses ML-DSA-87 at every level.
- **PKI-R13** (Changed 2026-12-05.) The scripted setup can create an SLH-DSA root next to the ML-DSA root, with a cross-signed issuing CA. The option is off by default. Its default parameter set is `SLH-DSA-SHA2-128s`; the parameter set is a setting. The docs name the clients that cannot verify such a chain, and the order of the CA certificates that a server sends.
- **PKI-R14** The compatibility table (PKI-R2) has a column for a chain with an SLH-DSA root, from real handshakes.
- **PKI-R15** No text of this spec's docs calls a classical root or certificate safe because of its key size.
- **PKI-R16** (New 2026-12-04.) The compatibility table is the data file `pki-matrix.toml`. A test writes each entry from a real handshake, with the version and the date. A unit test fails when the table in the docs differs from the file.
- **PKI-R17** (New 2026-12-05.) The scripted setup writes each ML-DSA leaf key in the seed-only form by default. An option writes the default form of OpenSSL. A test loads a key of the default setting into each of the four images.
- **PKI-R18** (New 2026-12-05.) The docs of the dual chain give, for each proxy, the config form and the chain that a client with both kinds of signature algorithm gets, from real handshakes. The HAProxy form uses two `default-crt` entries.
- **PKI-R19** (New 2026-12-05.) `pki/pqtk-ca.sh` stops with a non-zero exit and a reason when `openssl` is older than 3.5, when an algorithm is not in its list, when a target file or directory exists already, and when a DNS name has a character that is not permitted.
- **PKI-R20** (New 2026-12-05.) `init-root` stops when it gets no `--passfile` and no `--no-passphrase`. With a passphrase, the root key file is encrypted.
- **PKI-R21** (New 2026-12-05.) The root signs a request file only. No command of the script reads the root key and the issuing CA key together.
- **PKI-R22** (New 2026-12-05.) Each private key file of the script has the mode 0400. No output of the script holds private key text.
- **PKI-R23** (New 2026-12-05.) `install-issuing` verifies each certificate against its root, and checks that its public key is the key of the directory. It installs nothing when a check fails.

## Security requirements

- Root private keys never exist on a networked machine in the reference setup.
- Scripts never print private keys and set restrictive file permissions.
- The docs state that the OpenSSL backend is a reference, and that production use needs key protection that fits the organization.
- Run `crypto-change-review` on every change.

## Validation

- An end-to-end test: create the hierarchy, issue a leaf, serve it from a spec 01 image, connect with a client that trusts only the ML-DSA root, and assert success.
- A negative test: a client that trusts only the classical root must fail against an ML-DSA-only server.
- A dual-chain test: both an old and a new client succeed against one listener.

## Upstream plan

- Contribute ML-DSA support or tests to step-ca and cert-manager if they lack it.
- Report proxy gaps in dual-certificate selection.

## Open questions

1. Which proxies can select between an ECDSA and an ML-DSA certificate on one listener? Answered on 2026-12-05 for the four proxies, and moved into Design, Part 3.
9. Go 1.28 is not released. When it is, test a Go 1.28 client against nginx and HAProxy with an ML-DSA-only chain (UG-14). The result decides when the classical certificate of the dual chain can go.
2. Answered on 2026-12-04: rustls 0.23.44 and later with aws-lc-rs verifies ML-DSA (P; T for 0.23.47). Go verifies ML-DSA from 1.27 (P: the release notes); Go 1.26 does not. So Caddy and Traefik need a build with Go 1.27. Not tested by this project for Go.
6. Answered on 2026-12-04 (T, a manual test) and moved into Design: an OpenSSL 3.5.9 client verifies a chain with an SLH-DSA root in a TLS 1.3 handshake. Part 1 puts the test into the suite, with nginx and HAProxy as the server.
3. Does ML-DSA chain size (about 2,420 bytes per ML-DSA-44 signature) cause handshake failures in real networks?
4. Should the project wait for composite certificate standards before it recommends a dual approach?
5. What do SPIFFE and SPIRE support for ML-DSA?
13. Why does a Bouncy Castle 1.87 client with both roots of the cross-signed form fail with most CAs (Design, Part 2)? Read the BCJSSE path code, or ask upstream. It decides whether one trust file can serve a mixed fleet.

## Facts to verify

See `00-context.md` section 4.6 and section 10, items 6, 7. Every "reportedly" in this spec needs a primary source.
