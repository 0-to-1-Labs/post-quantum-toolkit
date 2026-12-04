# 06 — Classical-fallback monitor

Prefix: `MON`. Language: Rust. Phase: 1. Depends on: spec 01 (log format).

## Problem

Under the `compat` profile, a server accepts classical handshakes from old clients.
A team cannot move to `pq-required` until it knows which clients still fall back, and how many.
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
   Stock Caddy, Traefik, and Apache httpd cannot log the negotiated group (tested 2026-12-02; see `00-context.md` section 4.2.2). The monitor cannot cover them until upstream adds a field.
3. **Zeek passive mode (version 1, user decision 2026-12-03):** read Zeek `ssl.log` (JSON and TSV) from a file or standard input.
   It serves teams that cannot change proxy logs, and proxies that cannot log the group (Caddy, Traefik, Apache httpd).
   The monitor reads Zeek's log. It captures no packets and decrypts nothing.
   Not verified: which `ssl.log` field holds the negotiated group in TLS 1.3, and how Zeek names hybrid groups. Verify before the parser is written.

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
  The report states its own limit on every run: it knows nothing about traffic before the monitor started. For that period, treat every service as exposed.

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
- **MON-R8** The monitor handles log rotation without loss or double counting.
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
- Zeek: the `ssl.log` field and the name format for the negotiated group, per Zeek version.
- The log field for the server certificate signature algorithm in nginx, HAProxy, and Envoy. A static value from the image entrypoint is the fallback: the image knows its own certificate.
