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
- No neutral, runnable matrix was found. Verify before the build starts.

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

### Results

A JSON file per run, and a rendered matrix (Markdown and a static HTML page in `docs/`).
Each row: client, version, TLS library and version, default group, group when configured, the setting needed, result against `pq-required`, error text, test date.

### Middlebox test

A network stage between client and server that simulates known failure modes:
a ClientHello split across TCP segments, a small MTU, and a proxy that reads only the first packet.
The test records whether the handshake completes.

## Requirements

- **CMP-R1** The harness runs every client against every profile and records the negotiated group from the server log.
- **CMP-R2** Each client definition pins its version by image digest.
- **CMP-R3** A new client needs only a new directory with three files.
- **CMP-R4** The harness records the exact error text when a handshake fails.
- **CMP-R5** The matrix shows the test date and tool version per row.
- **CMP-R6** A scheduled run refreshes the matrix weekly and opens a pull request on a change.
- **CMP-R7** The harness runs on one machine with Docker in under 30 minutes for the full matrix.
- **CMP-R8** The matrix states the configuration needed to turn PQ on for each client that needs it.
- **CMP-R9** The middlebox test covers the three failure modes above.
- **CMP-R10** Results export as JSON with a published schema, so spec 02 and spec 09 can read them.
- **CMP-R11** The harness can target a user's own endpoint in place of the spec 01 image.
- **CMP-R12** The harness can test a user's own client container against the reference servers.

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

1. How should Safari and mobile clients (iOS, Android) be tested without paid device farms?
2. Should the matrix include TLS-terminating SDKs inside cloud services?
3. Where should the rendered matrix live? Hosting is the user's decision.
4. Is a weekly refresh enough during a fast-moving period?

## Facts to verify

See `00-context.md` section 10, items 7, 8. Also confirm that no equivalent public matrix exists.
