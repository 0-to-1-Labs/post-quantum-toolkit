# 06 — Classical-fallback monitor

Prefix: `MON`. Language: Rust. Phase: 1. Depends on: spec 01 (log format).

## Problem

The default profile is `pq-required` (`00-context.md` section 6). A team that cannot use it yet chooses `compat`, and then the server accepts classical handshakes from old clients.
Those connections are not protected: they have no protection against an attack on classical key exchange.
The team cannot leave `compat` until it knows which clients still fall back, and how many.
This also matches NSA action 6: detect weak cryptography in live traffic.

## Users

- An operations team that plans the move to `pq-required`.
- A security team that needs evidence of PQ coverage over time.

## Goals

- Report the share of connections per group class: hybrid, PQ, classical.
- Identify the clients behind classical handshakes.
- Give a clear signal when it is safe to turn on `pq-required`.

## Non-goals

- Packet capture or traffic decryption in version 1.
- A general log analytics product.
- Blocking of traffic. The proxy does that through its profile.

## Existing work

- Proxies can log the negotiated group, but nothing aggregates it for this purpose.
- General log tools (Vector, Fluent Bit, Loki) can count fields. This tool can ship as a recipe for them as well as a binary.
- Zeek and Suricata see handshakes on the wire. A passive mode can build on them later.

## Design

### Inputs

1. **Log tail:** JSON access logs in the spec 01 format, from a file or standard input.
2. **Native formats:** documented `log_format` snippets for stock nginx, HAProxy, and Envoy, with matching parsers.
   (2026-12-04) Each snippet makes the stock proxy write the spec 01 JSON line, so one parser reads the images and the stock proxies. `docs/monitor-log-formats.md` holds the snippets; a test runs each one in the official image.
   Stock Caddy, Traefik, and Apache httpd cannot log the negotiated group (tested 2026-12-02; see `00-context.md` section 4.2.2). The monitor cannot cover them until upstream adds a field.
3. **Zeek passive mode (version 1, user decision 2026-12-03):** read Zeek `ssl.log` (JSON and TSV) from a file or standard input.
   It serves teams that cannot change proxy logs, and proxies that cannot log the group (Caddy, Traefik, Apache httpd).
   The monitor reads Zeek's log. It captures no packets and decrypts nothing.
   Verified (T, 2026-12-04, Zeek 9.0.2, a live capture next to `pqtk-nginx`): the field `curve` holds the negotiated group, also in TLS 1.3 and for hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`; classical `secp384r1`). `version` is `TLSv13` or `TLSv12`. A refused handshake has `established: false` and no version; the monitor does not count it.
   Zeek's log has no signature algorithm of the server certificate, so that share is "not available" for Zeek input. The service name is the server name of the client, or the server address and port.

### Processing

For each connection, read `tls_group`, `tls_version`, `tls_cipher`, `client_addr`, `service`, and `user_agent` if present.
Read `tls_cert_sig` (the server certificate signature algorithm) if present, and map it to a class: `classical` or `pq`.
Normalize the group name first: proxies spell the same group in different ways (`secp384r1`, `SECP384R1`, `P-384`). The alias table lives in `profiles.toml`. The match ignores case.
Map the canonical name to a class with `profiles.toml`.
Aggregate by class, by client network (configurable prefix length), and by user agent family.

### Outputs

- **Prometheus metrics:** `pqtk_tls_handshakes_total{class,group,tls_version}` and `pqtk_tls_classical_clients` (a bounded top-N gauge).
- **Report:** `pqtk-monitor report --since 7d` prints a table and JSON:
  total connections, share per class, the top classical clients, and a daily trend.
- **Readiness verdict:** "ready for pq-required" when classical share stays under a threshold (default 0.1%) for a window (default 14 days).
- **Dashboards:** a Grafana dashboard JSON and example alert rules.
- **Exposure report:** `pqtk-monitor exposure [--since DATE]` lists, per service: the first and last date with a classical handshake, the count and share of classical handshakes, and the weakest cipher seen.
  A team uses it to decide which credentials to rotate: a secret that a service received or sent over a classical connection can be in a recorded session.
  The report treats each classical connection as not protected from the day it happened. The rotation guidance does not change (spec 09, page 9).
  The report states its own limit on every run: it knows nothing about traffic before the monitor started. For that period, treat every service as exposed.

### Commands (2026-12-04)

```
pqtk-monitor run     --input FILE|- --db FILE [--format pqtk|zeek] [--listen ADDR|off] [privacy options]
pqtk-monitor ingest  --input FILE|- --db FILE [--format pqtk|zeek] [privacy options]
pqtk-monitor report   (--db FILE | --input FILE|-) [--since 7d|24h|DATE] [--format table|json|csv] [--threshold PERCENT] [--window DAYS]
pqtk-monitor exposure (--db FILE | --input FILE|-) [--since 7d|DATE] [--format table|json|csv]
```

`run` follows the file and serves the metrics; it is the sidecar and the systemd mode. `ingest` reads to the end of the input and exits. `report` and `exposure` with `--input` read a file with no store: the one-shot batch mode.
Privacy options: `--client-addr truncated|full|hashed` (default `truncated`) and `--hash-key-file FILE`.
Exit codes: 0; 1 when `report` says "not ready" and the caller passed `--fail-not-ready`; 2 for an input or store error; 64 for a usage error.

Rules of the count:

- The day of a connection is the UTC date of its `time` field. A line with no `time` gets the date of the read.
- A line that is not a JSON object, or that has no `tls_version`, is a malformed line. The monitor counts it in `pqtk_monitor_lines_total{result="malformed"}` and goes on.
- A group that `profiles.toml` does not know is class `unknown` with reason `unknown_group`. A line with no group is class `unknown` with reason `no_group` (MON-R15).
- The metric label `group` holds a canonical name or `unknown`. The report lists the raw unknown names, at most 50 different names.
- The store keeps client networks for classical and unknown connections only.
- The readiness verdict is "ready" only when all of these are true: the store covers the whole window; and on each day of the window with traffic, the classical share and the unknown share are each under the threshold. An unknown connection is not proof of PQ key exchange.
- "Weakest cipher": a suite with a 128-bit key is weaker than one with a 256-bit key; a CBC suite is weaker than an AEAD suite of the same size; TLS 1.2 is weaker than TLS 1.3 for the same cipher.
- The keyed hash is HMAC-SHA-256 from aws-lc-rs, with the key from a file. The store holds the first 16 hex characters.

### Privacy

Client addresses are personal data in many jurisdictions.
The default stores addresses truncated to a network prefix (/24 for IPv4, /48 for IPv6).
A flag turns on full addresses. A second option stores a keyed hash.

### State

A local embedded store (SQLite) with daily roll-ups. Raw lines are not kept.

## Requirements

- **MON-R1** The monitor parses the spec 01 JSON log format.
- **MON-R2** The monitor parses the documented native formats for nginx, HAProxy, and Envoy. Caddy is deferred until Caddy can log the group (`upstream-gaps.md`, UG-1).
- **MON-R3** The monitor exposes the Prometheus metrics above.
- **MON-R4** Metric label cardinality is bounded. Client identity never appears as an unbounded label.
- **MON-R5** `report` gives the share per class and the top classical clients for a time range.
- **MON-R6** The readiness verdict uses a configurable threshold and window.
- **MON-R7** The default configuration truncates client addresses.
- **MON-R8** The monitor handles log rotation without loss or double counting. It saves its position in the store in the same transaction as the counts. Rotation by rename loses nothing. Rotation by copy and truncate loses the lines that the monitor did not read before the truncate; that is a property of the method, and the docs say so.
- **MON-R9** The monitor processes at least 50,000 lines per second on one core.
- **MON-R10** An unknown group name is counted as `unknown` and reported, never dropped.
- **MON-R11** The project ships equivalent recipes for Vector and Fluent Bit, for teams that do not want a new binary.
- **MON-R12** The monitor runs as a sidecar container, a systemd service, or a one-shot batch command.
- **MON-R13** The report exports CSV and JSON for audit evidence.
- **MON-R14** The monitor maps each proxy spelling of a group to one canonical name before it counts. `P-384`, `SECP384R1`, and `secp384r1` count as one group.
- **MON-R15** A line with a TLS version and no group (for example, from `pqtk-caddy`) counts as class `unknown`, with a separate reason label. It never counts as hybrid.
- **MON-R16** The monitor counts connections per certificate signature class when the input carries the field. The report shows the share per class. An input with no such field shows "not available", never zero.
- **MON-R17** The monitor parses Zeek `ssl.log` and produces the same metrics and report as for proxy logs.
- **MON-R18** `exposure` reports, per service, the first and last classical handshake, the classical count and share, and the weakest cipher suite seen. It exports table, JSON, and CSV. It prints the date the monitor's data starts and says that earlier traffic is unknown.
- **MON-R19** Every text of the monitor (report, exposure report, dashboard, alert) calls a classical connection "not protected". No text says that a classical connection is protected until a future event, and no text names a quantum computer as the condition of the risk. (New 2026-12-04; `00-context.md` section 1.6.)

## Security requirements

- The monitor reads logs and opens one metrics port. It needs no other privilege.
- The metrics endpoint binds to localhost by default.
- A malformed log line cannot crash the process. Fuzz the parsers.

## Validation

- Unit tests per parser with real sample lines from each proxy.
- A replay test: generate a known mix of handshakes with `pqtk-probe` against a spec 01 image, then assert the report matches.
- A fuzz target per parser.
- A throughput benchmark for MON-R9.

## Upstream plan

- Where a proxy cannot log the group by name, send a patch (shared with spec 01).
- Offer the Grafana dashboard to the proxy communities.

## Open questions

Answered on 2026-12-02 and moved into Design: nginx, HAProxy, and Envoy log the group by name, each with its own spelling. Caddy logs no group.

Also answered: a resumed TLS 1.3 session logs the group in nginx, HAProxy, and Envoy (tested 2026-12-02 with an OpenSSL 3.5.9 client).

Answered by the user on 2026-12-03: Zeek passive mode and certificate signature class are both in version 1 (MON-R16, MON-R17).

1. Is the 0.1% default threshold right? Collect field data.

## Facts to verify

`00-context.md` section 10, items 3 and 4, are done.

- TLS 1.2 session resumption: the logged group is not tested.
- Zeek: done for Zeek 9.0.2 (T, 2026-12-04). Other Zeek versions are not tested.
- The log field for the server certificate signature algorithm: none found in nginx, HAProxy, Envoy, or Caddy (2026-12-04, from the variable lists of each proxy; not a full source read). The images use the fallback: the entrypoint reads the certificate file with `pqtk-probe cert` (spec 01).
