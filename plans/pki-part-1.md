# Plan: spec 08, Part 1 — PQ certificate compatibility

Date: 2026-12-04. Status: approved by the user on 2026-12-04, as written. The build starts with P1.1.
Order: this is the first work after Phase 1 (user decision, 2026-12-04; `specs/README.md`, "Order of the remaining work").
Method: the same as Phase 1. Spec first, test first, and a fact from a handshake only.

## 1. The question that Part 1 answers

Which servers and which clients complete a TLS 1.3 handshake with a PQ certificate chain today?
The answer decides how much of Parts 2 to 4 (the reference CA, the dual chain, Kubernetes) is possible.
The output is a table from real handshakes (PKI-R2, PKI-R14), and the probe additions that make the table (PKI-R1).

## 2. What is known now

| Fact | Level |
|---|---|
| OpenSSL 3.5.9 makes ML-DSA and SLH-DSA keys and certificates with `openssl req` and `openssl x509`. | T |
| An OpenSSL 3.5.9 client verifies a chain with an ML-DSA-87 root or an SLH-DSA root in a TLS 1.3 handshake with `openssl s_server`. A wrong root fails. | T (manual, 2026-12-04) |
| `pqtk-probe tls --verify-cert` (rustls 0.23.47) passes with the ML-DSA chain and fails with the SLH-DSA chain. | T (manual) |
| The issuing CA certificate has 32,010 bytes under an `SLH-DSA-SHA2-256s` root and 6,849 bytes under an ML-DSA-87 root. | T (manual) |
| Go verifies ML-DSA certificates from 1.27. Go, BoringSSL, and AWS-LC have no SLH-DSA verification. | P |
| The pinned images: Caddy 2.11.9 is built with Go 1.27.3; Envoy 1.39.6 uses BoringSSL. | T (the startup lines) |

Sources: `specs/00-context.md` section 4.6; `specs/upstream-gaps.md`, UG-13.

## 3. Facts to verify in Part 1 (each one by a handshake)

1. nginx and HAProxy serve an ML-DSA leaf with its chain, under each profile. The self-test passes.
2. Caddy serves an ML-DSA leaf. Go 1.27 has ML-DSA in TLS 1.3 (P); Caddy's own support is not known.
3. Envoy serves an ML-DSA leaf. BoringSSL verifies ML-DSA in X.509 (P); the server side is not known.
4. Each proxy as a client: the backend hop with `PQTK_BACKEND_TLS=verify` against an ML-DSA backend, and against a backend with an SLH-DSA root.
5. Clients: `curl` with OpenSSL 3.5, Go 1.27, a rustls client, Python `ssl`, Node.js, Java with and without Bouncy Castle, and a browser if a headless run is possible. Each one against an ML-DSA chain and an SLH-DSA-root chain.
6. Two certificates on one listener (ECDSA and ML-DSA): which proxy selects by the client's `signature_algorithms`. This is open question 1 of spec 08; Part 3 needs the answer.
7. The cross-signed issuing CA: one issuing CA key, one certificate from an ML-DSA root and one from an SLH-DSA root. Which servers can send the right one, and which clients build the path.
8. Handshake size and time for ML-DSA-44, -65, and -87 leaves, and for each root type (PKI-R11). Open question 3 of spec 08 asks about real networks; Part 1 measures the bytes only.
9. Go accepts only seed-form ML-DSA private keys, and OpenSSL writes another form by default (reported in the cert-manager design document). Test it with Caddy.

A fact that fails here goes to the user before the next task, as in Phase 1.

## 4. Tasks

| Task | Covers | Test that proves it |
|---|---|---|
| P1.1 Spec changes first: the chain fields of the probe result (spec 11), the certificate matrix format (spec 08), and the smallest client definition (spec 05: one directory per client, pinned by digest). | PKI-R1, CMP-R2, CMP-R3 | Spec review. The user sees the changed IDs. |
| P1.2 Harness: `make_chain` with a parameter for the root, the issuing CA, and the leaf algorithm. Today it makes one classical chain. | — | A unit of the harness: `openssl verify` passes for each chain. |
| P1.3 Probe: report each certificate of the served chain with its signature algorithm and class (PKI-R1). `cert_strength` stays the leaf value; a new field gives the weakest signature in the chain. | PKI-R1, PRB (new ID) | e2e against `openssl s_server` with the three chains of section 2. The schema test passes. |
| P1.4 Servers: each of the four images with an ML-DSA chain, under each profile that the image has. Record what fails and the exact error. | PKI-R5, fact 1 to 3 | The profile matrix with a second certificate parameter. A cell that cannot work is a recorded refusal, not a skip. |
| P1.5 The SLH-DSA root on each server, and the backend hop of each proxy against both chain types. | PKI-R13, PKI-R14, fact 4 | e2e: the proxy with `PQTK_BACKEND_TLS=verify` connects or fails with a named reason. |
| P1.6 Clients: the small harness part of spec 05. A client is a container that makes one request and prints the result. | PKI-R2, CMP-R1, CMP-R4, fact 5 | Each client against each chain; the server log gives the negotiated group, and the client output gives the error text. |
| P1.7 Two certificates on one listener, and the cross-signed issuing CA. | PKI-R6 (the facts only), facts 6 and 7 | e2e per proxy: an old client gets the ECDSA chain, a new client gets the ML-DSA chain. |
| P1.8 Sizes and times. | PKI-R11, fact 8 | A measurement script, as `tools/loadtest.py`. A measurement, not a pass or fail test. |
| P1.9 The table and the report: `docs/private-pki.md` gets the table from the test output, with versions and dates. Upstream gaps go to `specs/upstream-gaps.md`. | PKI-R2, PKI-R14 | A unit test compares the table in the doc with the result file. |

**Gate after P1.4 and after P1.6: report to the user.** The results decide the scope of Parts 2 and 3. If no image can serve an ML-DSA leaf, the plan for Part 2 changes.

## 4.1 Progress

| Task | State (2026-12-05 UTC) |
|---|---|
| P1.1 | Done. New IDs: PRB-R23 and PKI-R16. Spec 05 names the first form of the client harness. |
| P1.2 | Done. `Harness.make_pki` makes the three chains; `tests/e2e/test_pki_chains.py`. |
| P1.3 | Done. The probe reports `cert_chain` and `cert_chain_signature_class`; 13 tests. |
| P1.4 | Done. 28 tests in `tests/e2e/test_pki_images.py`. Each image serves both PQ chains under each of its profiles. `pki-matrix.toml` holds the 12 server entries. **Gate: reported to the user.** |
| P1.5 | Done. 13 tests in `tests/e2e/test_pki_hop.py`. nginx and HAProxy verify both PQ chains as a client. Caddy and Envoy verify the ML-DSA chain and not the SLH-DSA root. Envoy needed a signature algorithm list on the hop: IMG-R39, new. |
| P1.6 | Done. Six client directories under `clients/` and the probe as the rustls client; 22 tests in `tests/e2e/test_pki_clients.py`. **Gate: reported to the user.** |
| P1.7 | Done. 7 tests in `tests/e2e/test_pki_dual.py`. nginx, HAProxy, and Envoy serve a classical and an ML-DSA certificate on one listener. The cross-signed issuing CA works for an OpenSSL client and a rustls client on one listener. The HAProxy cause is known since 2026-12-05: selection is by server name, so the form is two `default-crt` entries; HAProxy and Envoy give a client with both kinds the ECDSA chain (UG-17). Open: Caddy is not tested. |
| P1.8 | Done. `tools/pki_sizes.py` wrote `docs/pki-sizes.md`. |
| P1.9 | Done. `pki-matrix.toml` has 48 results; `docs/private-pki.md` holds the table and what it means. |

Facts 1, 2, 3, and 9 of section 3 are answered: yes, yes, yes, and yes (Caddy and Envoy need the seed-only key form).
Facts 4 and 5 are answered in `specs/00-context.md` section 4.6, "Clients with a PQ chain". New upstream gaps: UG-14 (Go), UG-15 (Envoy), UG-16 (Java).
After the gate (user decision: find the causes first): the Go cause is a documented workaround in Go 1.27.4 that an OpenSSL server does not accept; the Java Bouncy Castle client passes with one system property. Both are in UG-14 and UG-16. A seventh client directory, `java-bc-schemes`, holds the setting.

## 5. What Part 1 does not do

- No reference CA scripts, no cutover plan, no Terraform, and no Kubernetes work. Those are Parts 2 to 4.
- No change to a profile and no change to a default.
- No new cryptography. Every key and certificate comes from `openssl`.
- No claim about the public web. A public CA cannot issue a PQ certificate.

## 6. Risks

| Risk | Effect | Plan |
|---|---|---|
| A proxy cannot load an ML-DSA key. | PKI-R5 fails for that image. | Record it, add an upstream gap entry, and state it in the README. Do not patch the proxy. |
| The probe cannot verify an SLH-DSA chain (UG-13). | The probe is not a full test client for that column. | Use `openssl s_client` as the second client for that column, as the image tests do for groups. |
| The client list grows without limit. | Part 1 does not end. | Seven clients in the first run (fact 5). More clients wait for the rest of spec 05. |
| Large chains fail on a real network path. | The table looks better than the field. | Say so in the table. Part 1 runs on one Docker network. |

## 7. Decisions (user, 2026-12-04)

1. The first client list is the list of fact 5, with no browser.
2. The test root uses one SLH-DSA parameter set: `SLH-DSA-SHA2-256s`.
3. Part 1 has no browser.
