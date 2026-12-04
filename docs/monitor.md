# The classical-fallback monitor: `pqtk-monitor`

Under the `compat` profile, a server accepts classical handshakes from old clients.
`pqtk-monitor` counts those handshakes, finds the clients behind them, and tells you when `pq-required` is safe.

It reads logs. It captures no packets, decrypts nothing, and blocks nothing.

## What it reads

| Input | Notes |
|---|---|
| The JSON access log of the proxy images | From a file or standard input. See [The access log](proxy-images.md#the-access-log). |
| Native log formats of stock nginx, HAProxy, and Envoy | The docs give a `log_format` snippet for each, with a matching parser. |
| Zeek `ssl.log`, JSON and TSV | For teams that cannot change proxy logs, and for proxies that cannot log the group. |

Stock Caddy, Traefik, and Apache httpd cannot log the negotiated group. For those servers, use the Zeek input.

<!-- TODO: confirm the Zeek field for the negotiated group in TLS 1.3, and how Zeek names a hybrid group (specs/06-fallback-monitor.md, "Facts to verify"). -->

## What it does with each line

```mermaid
flowchart LR
    a["Log line"] --> b["Map the group name<br/>to one canonical name"]
    b --> c["Map the name to a class:<br/>hybrid, pq, classical"]
    c --> d["Count by class,<br/>by client network,<br/>by user agent family"]
    d --> e["Metrics"]
    d --> f["Report"]
    d --> g["Readiness verdict"]
    d --> h["Exposure report"]
```

Each proxy spells a group in its own way: `secp384r1`, `SECP384R1`, `P-384`. The monitor maps each spelling to one name before it counts.
The alias table is in `profiles.toml`.

Two rules protect the result:

- An unknown group name counts as `unknown`. The monitor reports it and never drops it.
- A line with a TLS version and no group (for example from `pqtk-caddy`) counts as `unknown`. It never counts as hybrid.

## Outputs

### Metrics

Prometheus metrics, on a port that binds to localhost by default:

- `pqtk_tls_handshakes_total{class,group,tls_version}`
- `pqtk_tls_classical_clients`: a top-N gauge with a fixed size.

The label set is bounded. A client identity never appears as an unbounded label.
The project ships a Grafana dashboard and example alert rules.

### Report

```
pqtk-monitor report --since 7d
```

The report gives the total connections, the share per class, the top classical clients, and a daily trend.
It prints a table, and it exports JSON and CSV for audit evidence.

When the input carries the certificate signature algorithm, the report also gives the share per certificate class.
An input with no such field shows "not available", never zero.

### Readiness verdict

The verdict is "ready for pq-required" when the classical share stays under a threshold for a window.
The defaults are 0.1% and 14 days. Both are settings.

Use it with the procedure in [Profiles](profiles.md#move-from-compat-to-pq-required).

### Exposure report

```
pqtk-monitor exposure --since 2026-12-01
```

Per service, the report lists the first and last date with a classical handshake, the count and share of classical handshakes, and the weakest cipher suite seen.
Use it to decide which credentials to rotate: a secret that crossed a classical connection can be in a recorded session.

**Limit:** the report knows nothing about traffic before the monitor started. It prints the date its data starts on each run.
For the time before that date, treat every service as exposed.

## Privacy

Client addresses are personal data in many jurisdictions.

- By default the monitor stores each address truncated to a network prefix: /24 for IPv4, /48 for IPv6.
- A flag turns on full addresses.
- A second option stores a keyed hash.

The monitor keeps daily roll-ups in a local SQLite store. It does not keep raw log lines.

## How to run it

The monitor runs in three ways: as a sidecar container, as a systemd service, or as a one-shot batch command.

<!-- TODO: add the exact run commands and flags when the CLI is final. The spec names `report --since` and `exposure --since` only. -->

If you do not want a new binary, the project ships equivalent recipes for Vector and Fluent Bit.

## Limits

- The monitor sees only what the log holds. A proxy that cannot log the group gives `unknown`.
- The exposure report starts at the first day of monitor data.
- The monitor reports. It does not block traffic; the proxy does that through its profile.
- The readiness verdict covers the clients that connected in the window. A client that connects once per quarter can be outside it.
