# Plan: spec 08, Part 3 — the dual chain and the cutover

Date: 2026-12-05. Status: done, but the matrix rows (section 4.1). The user decided the two questions of section 3 on 2026-12-05: two new settings, and the same log field, true or absent.
Method: spec first, test first, and a fact from a handshake only.

## 1. What Part 3 gives

A team with a classical private PKI can move to the PQ one with no outage.
During the move, one listener serves a classical and an ML-DSA certificate (PKI-R6), and the team can measure which clients still get the classical one.
The docs give a cutover plan with a rollback step at each stage (PKI-R7), and a test walks through it.

## 2. What is known now (all T, 2026-12-05)

| Fact | Source |
|---|---|
| nginx 1.31.10, HAProxy 3.3.19, and Envoy 1.39.6 select between an ECDSA and an ML-DSA certificate by the client's signature algorithms. The HAProxy form is two `default-crt` entries. | `tests/e2e/test_pki_dual.py` |
| A client that offers both kinds gets the ML-DSA chain from nginx, and the ECDSA chain from HAProxy and Envoy (UG-17). | The same |
| With a second, classical certificate, a Go 1.27.4 client connects to nginx and HAProxy again. | The same |
| **The log field `tls_cert_sig` is wrong with two certificates.** The image reads it from the first certificate file at startup. A connection that got the ECDSA certificate has `"tls_cert_sig":"ML-DSA-65"` in its log line. | A manual test, nginx and HAProxy |
| nginx has `$ssl_sigalg`: the signature scheme of the handshake, per connection (`ecdsa_secp384r1_sha384`, `mldsa65`). | A manual test |
| HAProxy has `ssl_f_sig_alg` and `ssl_f_key_alg`: of the certificate that this connection got (`ecdsa-with-SHA384`, `id-ml-dsa-65`). | A manual test |
| Envoy has `%DOWNSTREAM_LOCAL_SUBJECT%` only. It has no log value for the algorithm of the served certificate. Caddy has no placeholder for it. | The names in each binary; not a handshake |

The fourth fact is a defect of today, not only a task of Part 3: a user who adds a second certificate through an own template gets a false log field. The images have no setting for a second certificate, so no documented setup has the defect.

## 3. Decisions for the user

1. **How the images get the second certificate.** Proposed: two new settings, `PQTK_SECOND_CERT` and `PQTK_SECOND_KEY`, in `pqtk-nginx`, `pqtk-haproxy`, and `pqtk-envoy`. The image stops at startup unless one certificate is PQ and the other is classical. The self-test proves both chains with two handshakes.
2. **The log field with two certificates.** Proposed: keep the name `tls_cert_sig` and make it true per connection on nginx and HAProxy. On Envoy the field is absent when the listener has two certificates, and a `limit:` line says so. A wrong value is never written.

## 4. Tasks

| Task | Covers | Test that proves it |
|---|---|---|
| P3.1 Spec changes: spec 01 (the two settings, the log field rule, new IDs), spec 11 (a probe option that limits the offered signature algorithms to one class), spec 08 (Part 3 design). | PKI-R6 | Spec review. |
| P3.2 Probe: `--signature-class pq` or `classical` limits the offer, and the result names the signature scheme of the handshake. | New PRB IDs | e2e against `openssl s_server` with two certificates: each class gets its chain; a server with one class only refuses the other. |
| P3.3 nginx, HAProxy, Envoy: the two settings; the class check; the self-test with two handshakes; `tls_cert_sig` per connection. | PKI-R6, new IMG IDs | e2e per image: a classical client and an ML-DSA client both pass, and each log line names the right algorithm. Two certificates of one class stop the container. |
| P3.4 Caddy: test whether it selects between two certificates for one name. Then the settings, or an entry in `upstream-gaps.md`. | PKI-R6, PKI-R18 | e2e, or the recorded gap. |
| P3.5 The monitor with a dual listener: the report gives the share of connections per certificate class. | MON (existing) | e2e: a mix of clients against `pqtk-nginx`; the report counts match. |
| P3.6 The cutover plan, as a test and as a doc: classical only, both roots in the trust files, two certificates, measure, ML-DSA only. A rollback step at each stage. | PKI-R7 | e2e with `pqtk-nginx` and the reference CA: at each stage and after each rollback, each client kind connects as the plan says. |
| P3.7 Docs, the matrix, `crypto-change-review`. | PKI-R18 | The unit tests of the docs; the review list. |

**Gate after P3.3 and after P3.7: report to the user.**

## 4.1 Progress

| Task | State |
|---|---|
| P3.1 | Done. New IDs: IMG-R40 to IMG-R42, PRB-R24. UG-18 is new. |
| P3.2 | Done. `pqtk-probe tls --signature-class pq` or `classical`. The result has no new field: `cert_key_algorithm` shows the certificate. |
| P3.3 | Done. 20 tests in `tests/e2e/test_image_second_cert.py`. Two facts found: Envoy needs the PQ certificate first, and nginx has no signature scheme for a resumed session (the field is absent then). |
| P3.4 | Done. Caddy selects between two `tls` directives; `pqtk-caddy` has the settings. Its log has no field with two certificates. 25 tests in the file now. |
| P3.5 | Done. `test_two_certificates_give_the_share_of_each_class` in `tests/e2e/test_monitor.py`: 5 classical and 15 PQ connections give 25 % and 75 %. |
| P3.6 | Done. `tests/e2e/test_pki_cutover.py` and the plan table in `docs/private-pki.md`. A fact found: on nginx, a client that offers both kinds and has the old trust file fails at stage 2. |
| P3.7 | Done, but the matrix: it has no rows for two certificates. |

## 5. What Part 3 does not do

- No composite or hybrid certificate. The standards are not settled; the spec records the status only.
- No change to a profile. A profile is about key exchange; the second certificate is a separate setting.
- No fix for Go 1.27.4 or Java. The dual chain is the way around them (UG-14, UG-16).
- No Kubernetes work (Part 4).

## 6. Risks

- **A dual listener weakens the claim.** A connection with the classical chain has no protection against a forged classical certificate. The startup `limit:` line, the docs, and the log field must each say it.
- **HAProxy and Envoy prefer the classical certificate.** A client that offers both kinds stays on the classical chain until the server drops it. The measure step of the cutover cannot show "ready" for such a client. The plan must say how a team finds out: a test with an ML-DSA-only listener or port.
