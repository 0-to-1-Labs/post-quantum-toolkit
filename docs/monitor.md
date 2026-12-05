# The fallback monitor: `pqtk-monitor`

The default profile is `pq-required`. Under the `compat` profile, your explicit choice, a proxy still accepts classical handshakes from old clients.
Those connections are not protected.
`pqtk-monitor` reads the access log, counts the connections per key exchange class, and tells you which clients still fall back.
It answers one question: "Can we turn on `pq-required`?"

The tool is not released yet; build it from this repository (`cargo build --release -p pqtk-monitor`), or use the `pqtk-monitor` image.

## Quick start

```
docker compose -f images/nginx/compose.monitor.yaml up -d
tools/mix.sh pqtk-nginx-monitor-example_default pqtk-nginx:8443 70 30
docker compose -f images/nginx/compose.monitor.yaml exec pqtk-monitor \
  /pqtk-monitor report --db /data/monitor.db --since 1h
curl -s localhost:9145/metrics | grep pqtk_tls_handshakes_total
```

The example sets `PQTK_PROFILE: compat` as an explicit choice, so that it has classical connections to count.
`tools/mix.sh` makes 70 hybrid and 30 classical requests. The report then shows 70% and 30%, the client network of the classical requests, and the verdict "not ready".

## Three ways to run it

| Mode | Command | Use |
|---|---|---|
| Sidecar or service | `pqtk-monitor run --input FILE --db FILE` | Follows the log file, keeps the store current, serves metrics. |
| Batch into a store | `pqtk-monitor ingest --input FILE --db FILE` | Reads to the end of the file and exits. A second run does not count a line twice. |
| One shot | `pqtk-monitor report --input FILE` | No store. Reads the file and prints the report. `-` is standard input. |

`packaging/systemd/pqtk-monitor.service` is a unit file for the first mode. It is not tested on a systemd host yet.

## What it reads

1. **The access log of the proxy images.** One JSON object per line; `schemas/access-log.v1.json` is the schema.
   `pqtk-nginx` and `pqtk-envoy` write a second copy to a file with `PQTK_ACCESS_LOG_FILE`. For `pqtk-haproxy` and `pqtk-caddy`, pipe the container output: `docker logs -f <container> | pqtk-monitor run --input - --db FILE`.
2. **A stock nginx, HAProxy, or Envoy** with the log format that `pqtk-config generate` prints. It is the same JSON line.
3. **Zeek `ssl.log`**, JSON or TSV: `--format zeek` (with `run` and `ingest`) or `--input-format zeek` (with `report` and `exposure`). Use it when you cannot change the proxy log, or when the proxy cannot log the group (Caddy, Traefik, Apache httpd). The monitor reads Zeek's log. It captures no packet and decrypts nothing.

## The classes

| Class | Meaning |
|---|---|
| `hybrid` | A hybrid group, for example `X25519MLKEM768`. |
| `pq` | A pure ML-KEM group. |
| `classical` | A classical group. The connection is not protected: it has no protection against an attack on classical key exchange. |
| `unknown` | The line has no group (`pqtk-caddy`), or a group name that the tool does not know. **An unknown connection is never counted as hybrid.** |

Each report prints this line: `note: a classical connection is not protected: it has no protection against an attack on classical key exchange`.

Proxies spell one group in different ways: `secp384r1`, `SECP384R1`, `P-384`. The monitor maps each spelling to one name, with the table in `profiles.toml`.

## The readiness verdict

`report` ends with one line. It says "ready for pq-required" only when all of these are true:

- the store covers the whole window (default: 14 days);
- on each day of the window with traffic, the classical share is under the threshold (default: 0.1%);
- on each of those days, the unknown share is under the threshold also.

Change the numbers with `--threshold PERCENT` and `--window DAYS`. `--fail-not-ready` gives exit code 1 for "not ready", for a script.
The default threshold is a first value, not a tested one. Choose your own from your traffic.

## The exposure report

`pqtk-monitor exposure` lists each service that had a classical handshake: the first and the last time, the count and the share, and the weakest cipher suite.
Use it to decide which credentials to rotate. A secret that crossed a classical connection can be in a recorded session.

The report prints its own limit on every run: **it knows nothing about traffic before the monitor started.** For that period, treat every service as exposed.

## Metrics

`run` serves `http://127.0.0.1:9145/metrics`:

| Metric | Labels |
|---|---|
| `pqtk_tls_handshakes_total` | `class`, `group`, `tls_version` |
| `pqtk_tls_unknown_total` | `reason`: `no_group` or `unknown_group` |
| `pqtk_tls_cert_signatures_total` | `class`: `classical`, `pq`, `unknown`. No series when the log has no `tls_cert_sig` field. |
| `pqtk_tls_classical_clients` | `client`: the top client networks, at most `--top` series (default 10) |
| `pqtk_monitor_lines_total` | `result`: `parsed` or `malformed` |

Every label has a bounded set of values. The counters start at zero when the process starts; the store keeps the history.
The endpoint has no TLS and no login. It listens on localhost by default. `--listen off` turns it off.

`recipes/grafana/` has a dashboard and four alert rules. `recipes/vector/` and `recipes/fluent-bit/` give the first metric with no new binary; they have no store, no report, and no verdict.

## Privacy

A client address is personal data in many places. The monitor keeps as little as it can:

- The store holds **no raw log line**, and no path, method, or status.
- It keeps a client only for classical and unknown connections. A hybrid client is counted and not stored.
- The default keeps the network, not the address: `/24` for IPv4 and `/48` for IPv6.
- `--client-addr hashed --hash-key-file FILE` keeps a keyed hash (HMAC-SHA-256). Keep the key file private: with the key, a person can test a guess of an address.
- `--client-addr full` keeps the full address. Use it only when your rules permit it.

## Limits

- The monitor counts what the proxy logs. `pqtk-nginx`, `pqtk-envoy`, and `pqtk-caddy` log one line per HTTP request, not per TLS connection; one connection with ten requests is ten lines. `pqtk-haproxy` logs a request also. The shares are shares of requests in `http` mode and of connections in `tcp` mode and for Zeek.
- A failed handshake is not in the count. A client that the server refused does not show in the report. Under `pq-required`, that covers every client with no hybrid group.
- `unknown` blocks the readiness verdict. With `pqtk-caddy` every line is `unknown`, so the verdict never says "ready"; use Zeek for that proxy.
- A TLS 1.2 line from Zeek with no curve (RSA key exchange) is `unknown`, not `classical`.
- Log rotation by rename loses nothing. Rotation by copy and truncate loses the lines that the monitor did not read before the truncate. If a file is rotated two times before the monitor opens it, the monitor never sees that file.
- The day of a connection is the UTC date of its `time` field.
- Zeek is tested with version 9.0.2 only. Zeek's log has no certificate signature algorithm, so that share is "not available".
- The monitor does not block traffic and does not prove post-quantum key exchange. The proof is a handshake: `pqtk-probe check`.
