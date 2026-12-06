# 05 — Client compatibility harness

Prefix: `CMP`. Language: Python. Phase: 2. Depends on: specs 01, 11.

## Problem

A team wants the `pq-required` profile but does not know which of its clients will break.
Browsers are fine. The risk is in everything else: Java services, Python scripts, old curl, mobile SDKs, monitoring agents, partner integrations.
No public, current, reproducible table answers "does client X at version Y negotiate a hybrid group?"

## Users

- A team that plans to move from `compat` to `pq-required`.
- Maintainers of client libraries who want to see their status.
- The other specs, which cite this data.

## Goals

- A reproducible test of many real clients against the spec 01 images.
- A published matrix: client, version, default behavior, and behavior when configured.
- A middlebox test for the larger ClientHello.

## Non-goals

- Tests of server software. Spec 01 and spec 02 cover that.
- Performance benchmarks beyond a basic handshake time.

## Existing work

- Cloudflare publishes a PQ support page and aggregate adoption statistics.
- Vendor posts describe single clients.
- No neutral, runnable matrix was found. Not verified again on 2026-12-06: the build started on the user's decision, with no new search.

## Design

### Method

1. Start a spec 01 image under a profile.
2. Start a client container at a pinned version.
3. The client makes one HTTPS request with default settings.
4. Read the negotiated group from the server access log, matched by a unique request path.
5. Repeat with the client's PQ setting turned on, if one exists.
6. Repeat against `pq-required` to record the failure mode and error text.

The server log is the source of truth. The client's own report is a cross-check only.

### Client list for version 1

| Family | Clients |
|---|---|
| Browsers | Chrome, Firefox, Edge (Playwright). Safari through a manual or macOS runner. |
| CLI | curl (per TLS backend), wget, OpenSSL `s_client` |
| Python | `ssl`, requests, httpx, aiohttp, across Python 3.9 to 3.14 and base images |
| Java | JDK 11, 17, 21, 25 `HttpClient`; Netty; OkHttp |
| Go | `net/http` across Go 1.22 to current |
| Rust | reqwest with rustls and with native-tls |
| Node.js | 18, 20, 22, 24 |
| .NET | 6, 8, 10 on Linux |
| Others | PHP curl, Ruby `net/http`, PostgreSQL `libpq`, gRPC clients |

Each client is a small directory: a Dockerfile, a one-request script, and a `client.toml` with versions.
**The first part (2026-12-04).** Spec 08, Part 1 builds the smallest form of this harness first (`plans/pki-part-1.md`, task P1.6), because the PKI work moved ahead of this spec. It has the directory form above under `clients/<name>/`, a base image pinned by digest (CMP-R2), and seven clients: curl with OpenSSL 3.5, Go 1.27, a rustls client, Python `ssl`, Node.js, and Java with and without Bouncy Castle.
The one-request script gets three values in the environment: `PQTK_URL`, `PQTK_CA_FILE`, and `PQTK_REQUEST_ID`. It makes one HTTPS request to `$PQTK_URL/$PQTK_REQUEST_ID`, trusts only the certificates in `$PQTK_CA_FILE`, prints the client's own error text, and exits 0 only when the request succeeded.
The rest of this spec (the profile matrix per client, the middlebox test, the weekly run) builds on that form later.

**The matrix build (2026-12-06; `plans/compat-harness.md`).** The user decided: the complete client list, the middlebox test after the matrix, and a scheduled run that fails on a change.

- `client.toml` can hold a list `[[versions]]`: each entry has a `label` and the name of a pinned base image in `images/_shared/versions.env`. The one Dockerfile builds each version; `base` names its build argument.
- A fourth value in the environment is optional: `PQTK_PQ=on`. The program then turns on the PQ setting of the client. `client.toml` describes that setting in `[pq] setting`. A client with no setting has no `[pq]` table and gets no such request.
- `client.toml` can name a server stage, `stage`. `http` is the default. `tcp-postgres` is `pqtk-nginx` in the tcp mode in front of a PostgreSQL server; its log line has no request path, so the harness takes the next new line.
- `client.toml` can say `blocked = "<reason>"`. The harness then makes no row for the client, and the docs give the reason.
- The matrix file is `compat-matrix.toml` at the top of the repository. `tests/e2e/test_compat_matrix.py` writes it with `PQTK_WRITE_COMPAT_MATRIX=1`. With no such variable, the test fails when a result or a group differs from the file.
- The control: each client must pass under `compat`, which has a classical group. A client that fails there has another problem than the key exchange. (A defect in the first .NET test program showed the need: its certificate check failed, and the rows looked like a key exchange failure.)
- The server certificate is a classical chain. The question of this matrix is the key exchange; spec 08 has the matrix of the certificate chains.
- The command `pqtk-compat` has two forms: `client-image IMAGE` (CMP-R12) and `endpoint URL --ca-file FILE` (CMP-R11). For an endpoint, the harness cannot read the server log: the result is the report of the client, and each request has its own path.

### Results

A JSON file per run, and a rendered matrix (Markdown and a static HTML page in `docs/`).
Each row: client, version, TLS library and version, default group, group when configured, the setting needed, result against `pq-required`, error text, test date.

### Middlebox test

A network stage between client and server that simulates known failure modes:
a ClientHello split across TCP segments, a small MTU, and a proxy that reads only the first packet.
The test records whether the handshake completes.

**Built 2026-12-06.** `tools/middlebox/relay.py` is a TCP relay with one port per mode; it does no cryptography. The server certificate has the name of the relay, so each client checks the certificate as usual. `tests/e2e/test_middlebox.py` runs 14 client versions (one per TLS library, and controls with no hybrid group) through each mode and writes `middlebox-matrix.toml`.
- "A small MTU" is a maximum segment size of 536 bytes on both sides of the relay (`TCP_MAXSEG`). It is not a change of the interface MTU, and it does not test path MTU discovery or a dropped ICMP message.
- "A proxy that reads only the first packet" is a rule on sizes: the relay resets a connection whose ClientHello record is larger than the segment size of that connection. The rule does not depend on timing.
- Results (T): the modes split and small segments change no result. In the third mode, each client with a ClientHello over 1,448 bytes fails, also under `compat`, because the device acts before the server can answer.

## Requirements

- **CMP-R1** The harness runs every client against every profile and records the negotiated group from the server log. The reference server is `pqtk-nginx`.
- **CMP-R2** Each client definition pins its version by image digest.
- **CMP-R3** A new client needs only a new directory with three files.
- **CMP-R4** The harness records the exact error text when a handshake fails.
- **CMP-R5** The matrix shows the test date and tool version per row.
- **CMP-R6** A scheduled run tests the matrix weekly with the newest upstream images. A change of a result fails the run and opens an issue with the difference (changed 2026-12-06, user decision: no pull request step yet; it needs a repository setting).
- **CMP-R7** The harness runs on one machine with Docker in under 30 minutes for the full matrix.
- **CMP-R8** The matrix states the configuration needed to turn PQ on for each client that needs it.
- **CMP-R9** The middlebox test covers the three failure modes above. Each entry has the size of the ClientHello and the segment size, from the relay.
- **CMP-R10** Results export as JSON with a published schema, so spec 02 and spec 09 can read them.
- **CMP-R11** The harness can target a user's own endpoint in place of the spec 01 image.
- **CMP-R12** The harness can test a user's own client container against the reference servers.
- **CMP-R13** Each client passes under `compat` before its other rows count. A client that fails there stops the test with the error text.
- **CMP-R14** A client that the harness cannot test has `blocked` with the reason in its `client.toml`, and the docs list it. No row exists for it.
- **CMP-R15** A test run with no setting tests a guard set: one client version per TLS library. `PQTK_COMPAT_FULL=1` tests each client version and the middlebox test; the weekly job sets it.

## Security requirements

- Test certificates and keys are generated per run and never reused.
- The harness makes no connection outside its Docker network, except in CMP-R11 mode.

## Validation

- A known-answer set: Chrome and Go must negotiate `X25519MLKEM768`; a client pinned to OpenSSL 3.0 must not.
- Cross-check five rows by hand with packet capture before the first release.

## Upstream plan

- File an issue with each client library that lacks PQ support or has it off by default, with the reproducible test.
- Offer the matrix to projects that maintain support pages.

## Open questions

1. How should Safari and mobile clients (iOS, Android) be tested without paid device farms? Also Chrome and Edge: the branded builds have no Linux arm64 package; the matrix has Chromium.
5. gRPC clients and `libpq` need an ALPN protocol from the server (`h2`, `postgresql`). The images set none. The user decided on 2026-12-06 that the images get both (IMG-R43, IMG-R44). Built: `clients/grpc-python` and `clients/libpq` have rows.
6. Answered 2026-12-06 (user): the complete matrix and the middlebox test run in the weekly job only. Each push runs a small set, one client per TLS library, as a guard (CMP-R15). Reason: a CI run with the complete matrix took one hour.
2. Should the matrix include TLS-terminating SDKs inside cloud services?
3. Where should the rendered matrix live? Hosting is the user's decision.
4. Is a weekly refresh enough during a fast-moving period?

## Facts to verify

See `00-context.md` section 10, items 7, 8. Also confirm that no equivalent public matrix exists.
