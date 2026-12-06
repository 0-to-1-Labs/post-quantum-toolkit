# Plan: spec 05 — the rest of the client compatibility harness

Date: 2026-12-06. Status: built, with the middlebox test. The user decided the three questions of section 4 on 2026-12-06.
Order: fourth in `specs/README.md`, "Order of the remaining work".
Method: spec first, test first, and a fact from the server log of a real handshake only.

## 1. What this plan gives

A table that answers one question for a team: "which of my clients break under `pq-required`?"
Each row comes from a real request of a real client at a pinned version, and the negotiated group comes from the server log.

## 2. What exists (spec 08, Part 1)

- Seven clients under `clients/`: `curl` with OpenSSL 3.5, Go 1.27, Python `ssl` 3.14, Node.js 24, Java 25, and Java with Bouncy Castle (two forms). One version each.
- The form of a client: a `Dockerfile`, a one-request program, and `client.toml`. The program gets `PQTK_URL`, `PQTK_CA_FILE`, and `PQTK_REQUEST_ID`.
- The tests of today ask one question only: does the client accept a PQ certificate chain. They do not record the negotiated group per profile.

## 3. What is missing

| Part | Requirements |
|---|---|
| The profile matrix: each client against `compat` and `pq-required`, the group from the server log, the error text. | CMP-R1, CMP-R4 |
| More than one version per client: one directory, a list of pinned base images. | CMP-R2, CMP-R3 |
| The run with the PQ setting of the client turned on, and the name of that setting. | CMP-R8 |
| The result file with a schema, and the rendered matrix (Markdown and HTML in `docs/`). | CMP-R5, CMP-R10 |
| A user's own endpoint, and a user's own client container. | CMP-R11, CMP-R12 |
| The middlebox test. | CMP-R9 |
| The weekly run that opens a pull request. | CMP-R6 |
| The clients of the spec list that do not exist yet: browsers, `wget`, requests/httpx/aiohttp, Netty, OkHttp, reqwest, .NET, PHP, Ruby, `libpq`, gRPC. | The client list |

## 4. Decisions for the user

1. **The clients of the first build.** Proposed: the families that exist, across their versions (Python 3.9 to 3.14, Go 1.22 to 1.27, Node.js 18 to 24, Java 11 to 25, `curl` with OpenSSL 3.0 and 3.5 and with GnuTLS), plus `wget` and .NET. Browsers and the remaining libraries follow in a second build.
2. **The middlebox test.** Proposed: after the matrix, as its own task with its own gate. It needs a network stage that the project does not have yet.
3. **The weekly run (CMP-R6).** Proposed: a scheduled workflow that runs the harness and fails with a diff when the matrix changes. A workflow that opens a pull request needs a repository setting from the user; it can follow.

**Answers (2026-12-06):** 1. **the complete spec list**; 2. the middlebox test after the matrix; 3. a scheduled run that fails on a change.

## 5. Tasks (after the decisions)

| Task | Covers | Test that proves it |
|---|---|---|
| C1 Spec changes: the version list in `client.toml`, the PQ setting variable, the result schema, new IDs. | CMP-R2, CMP-R3 | Spec review. |
| C2 The runner: one client version against one image and one profile; the group from the access log by the request path; the error text. | CMP-R1, CMP-R4 | e2e: the known-answer set. A current client negotiates `X25519MLKEM768`; a client with OpenSSL 3.0 gets `X25519` under `compat` and fails under `pq-required`. |
| C3 Versions: each family across its pinned versions. | CMP-R2 | e2e: each row has a result; a unit test checks each pin. |
| C4 The PQ setting: `PQTK_PQ=on` in the environment of the program; `client.toml` names the setting. | CMP-R8 | e2e: a client with a setting changes its group. |
| C5 The result file, its schema, and the rendered matrix. | CMP-R5, CMP-R10 | Unit: the schema; the rendered files equal the result file. |
| C6 A command for a user's endpoint and a user's client image. | CMP-R11, CMP-R12 | e2e against a local server and a local client image. |
| C7 The new client families of decision 1. | The client list | e2e per client. |
| C8 Docs, the upstream issues list, `crypto-change-review`. | Upstream plan | The unit tests of the docs. |

**Gate after C2 and after C8: report to the user.**

## 5.1 Progress

| Task | State |
|---|---|
| C1 | Done. New IDs: CMP-R13, CMP-R14. CMP-R6 changed. |
| C2, C3 | Done. `python/pqtk_harness/compat.py` and `compat_run.py`; `tests/e2e/test_compat_matrix.py`. 59 client versions, 231 rows, about 8 minutes. |
| C4 | Done. `PQTK_PQ=on`; a setting exists for `curl`, `openssl s_client`, Node.js, PHP curl, the JDK provider, and Go with an old `go.mod`. Python has none. |
| C5 | Done. `compat-matrix.toml`, `schemas/compat-matrix-v1.schema.json`, the table in `docs/client-compatibility.md`, and `docs/client-matrix.html`. |
| C6 | Done. `pqtk-compat client-image` and `pqtk-compat endpoint`. |
| C7 | Done for 13 new directories. Not possible yet: gRPC and `libpq` (no ALPN setting in the images), Chrome, Edge, Safari. |
| C8 | Done. The weekly job `retest.yml` runs the matrix. |
| Middlebox | Done. `tools/middlebox/relay.py`, `tests/e2e/test_middlebox.py` (15 tests), `middlebox-matrix.toml`. |

Facts found in the build (T, 2026-12-06):
- The `go` line of `go.mod` decides whether Go offers a hybrid group, not only the compiler.
- Each official Python image from 3.9 to 3.14 is on Debian 13 with OpenSSL 3.5 now. The base image decides.
- reqwest 0.12 with `rustls-tls` uses ring and has no hybrid group.
- Python has no setting for the group list.
- Under `cnsa`, only Go 1.26 and later and Bouncy Castle pass with default settings.
- The images set no ALPN protocol: no gRPC and no `libpq` through them (spec 01, open question 6).

## 6. Facts to verify first

1. Which pinned base images exist for the old versions (Python 3.9, Go 1.22, Node.js 18, JDK 11), and which TLS library each one has.
2. The PQ setting of each client, where one exists, from its own documentation, and then by a handshake.
3. That no equal public matrix exists (spec 05, "Existing work").

## 7. Risks

- **The run time.** CMP-R7 sets 30 minutes for the full matrix. Many versions times two profiles times the PQ setting can exceed it. The runner must reuse one server per profile.
- **Old base images.** An image of an end-of-life version gets no updates; its digest pin is a fact of one day.
