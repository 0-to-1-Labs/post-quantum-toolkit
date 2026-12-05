# 08 — Private PKI with ML-DSA

Prefix: `PKI`. Language: Python, Rust (probe additions). Phase: first after Phase 1 (user decision, 2026-12-04; `specs/README.md`, "Order of the remaining work"). Depends on: specs 01, 11.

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
  A second way to get the same property with wider client support: cross-sign the issuing CA from an ML-DSA root and from an SLH-DSA root, and let each client trust the root it can verify. Part 1 tests it.
- **Issuing CA:** online, ML-DSA-65 by default, short-lived leaf certificates.

Three backends behind one interface:
1. OpenSSL 3.5 command line, for learning and for small teams.
2. step-ca or another open source CA, if it supports ML-DSA.
3. AWS Private CA through Terraform, for teams that prefer a managed CA.

### Part 3: Dual-chain transition

During migration a server must serve old and new clients. Options to test and document:

1. **Two certificates on one listener.** The server selects by the client's `signature_algorithms`. Verify which proxies support this for ML-DSA.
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
- **PKI-R3** A scripted setup creates the two-level hierarchy with the OpenSSL backend.
- **PKI-R4** Leaf certificates default to a lifetime of 7 days or less, with automated renewal.
- **PKI-R5** The spec 01 images serve an ML-DSA certificate where the proxy and library support it. (Tested 2026-12-05: each of the four images serves an ML-DSA leaf with its chain, under each of its profiles. Caddy and Envoy need the seed-only form of the private key; the docs give the command.)
- **PKI-R6** The spec 01 images serve a classical and an ML-DSA certificate on one listener where the proxy supports it.
- **PKI-R7** The docs give a cutover plan with a rollback step at each stage.
- **PKI-R8** The root key ceremony is documented, with the root key offline.
- **PKI-R9** Revocation is covered: short lifetimes first, CRL or OCSP where needed.
- **PKI-R10** The Terraform module creates an ML-DSA hierarchy in AWS Private CA.
- **PKI-R11** The docs record handshake size for each ML-DSA parameter set and the effect on latency. (Part 1, 2026-12-05: `docs/pki-sizes.md` has the sizes and a handshake rate per chain type, from `tools/pki_sizes.py`. The effect on a real network path is not measured.)
- **PKI-R12** The parameter sets are settings. A `cnsa` option uses ML-DSA-87 at every level.
- **PKI-R13** The scripted setup can create the root with SLH-DSA in place of ML-DSA. The option is off by default. The docs name the clients that cannot verify such a chain.
- **PKI-R14** The compatibility table (PKI-R2) has a column for a chain with an SLH-DSA root, from real handshakes.
- **PKI-R15** No text of this spec's docs calls a classical root or certificate safe because of its key size.
- **PKI-R16** (New 2026-12-04.) The compatibility table is the data file `pki-matrix.toml`. A test writes each entry from a real handshake, with the version and the date. A unit test fails when the table in the docs differs from the file.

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

1. Which proxies can select between an ECDSA and an ML-DSA certificate on one listener? **Answered in part (T, 2026-12-05; `tests/e2e/test_pki_dual.py`):** nginx 1.31.10, HAProxy 3.3.19, and Envoy 1.39.6 load both and select by the client's signature algorithms. A client with ML-DSA only gets the ML-DSA chain from each one. A client with both kinds gets the ML-DSA chain from nginx and HAProxy, and the ECDSA chain from Envoy. A Go 1.27.4 client connects to nginx and HAProxy again, with the ECDSA chain. Caddy is not tested. See question 11 for HAProxy.
11. HAProxy with two `crt` entries on one bind line refuses an `openssl s_client` that has classical signature algorithms only (alert 40), while the Go client connects (T). The cause is not known. Part 3 must find the right HAProxy form (a `crt-list`, or another one) before it documents a dual chain for HAProxy.
12. The cross-signed issuing CA works for two kinds of client on one listener (T): the server sends the leaf, the CA certificate of the SLH-DSA root, and the CA certificate of the ML-DSA root. An OpenSSL client that trusts the SLH-DSA root passes, and a rustls client that trusts the ML-DSA root passes. An OpenSSL client that trusts the ML-DSA root only fails: OpenSSL takes the first CA certificate of the list. Does Part 2 make this the form of the SLH-DSA root option?
9. Go 1.27.4 clients fail with an ML-DSA chain from an OpenSSL server (nginx, HAProxy), and Java 25 clients fail with default settings (UG-14, UG-16; the causes are known since 2026-12-05). So an ML-DSA-only nginx or HAProxy refuses common service clients today, and the dual-chain transition of Part 3 is needed for a real fleet. Open: does the reference design put Caddy or Envoy in front where Go clients must connect, or wait for Go 1.28?
10. An SLH-DSA-SHA2-256s root makes a certificate message of 37,624 bytes. Bouncy Castle refuses it at its default limit of 32,768 bytes (T). Should the SLH-DSA root option use `SLH-DSA-SHA2-128s` (a 10 KB issuing CA certificate) by default?
8. Should the reference CA scripts (Part 2) write each ML-DSA leaf key in the seed-only form? It is the one form that all four proxies read (T). The seed-only form is also the smallest file.
2. Answered on 2026-12-04: rustls 0.23.44 and later with aws-lc-rs verifies ML-DSA (P; T for 0.23.47). Go verifies ML-DSA from 1.27 (P: the release notes); Go 1.26 does not. So Caddy and Traefik need a build with Go 1.27. Not tested by this project for Go.
6. Answered on 2026-12-04 (T, a manual test) and moved into Design: an OpenSSL 3.5.9 client verifies a chain with an SLH-DSA root in a TLS 1.3 handshake. Part 1 puts the test into the suite, with nginx and HAProxy as the server.
7. Which proxies and clients accept a cross-signed issuing CA (an ML-DSA root and an SLH-DSA root)?
3. Does ML-DSA chain size (about 2,420 bytes per ML-DSA-44 signature) cause handshake failures in real networks?
4. Should the project wait for composite certificate standards before it recommends a dual approach?
5. What do SPIFFE and SPIRE support for ML-DSA?

## Facts to verify

See `00-context.md` section 4.6 and section 10, items 6, 7. Every "reportedly" in this spec needs a primary source.
