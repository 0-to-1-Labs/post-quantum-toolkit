# M5 report: the fallback monitor

Date: 2026-12-04. Branch: `m1-thin-path`. All M5 tasks (M5.1 to M5.13) are built and tested.

## 1. Result

| Check | Result |
|---|---|
| Rust tests (`cargo test`) | 154 pass |
| Python tests (`pytest`: unit, e2e, crosscheck) | 888 pass, 67 skip (a skip is a matrix row that does not apply to that image) |
| Throughput (MON-R9) | About 670,000 lines per second on this host (500,000 lines, one process, release build). The requirement is 50,000. |
| Lint: `cargo fmt`, `cargo clippy -D warnings`, `cargo deny`, `ruff`, `mypy --strict`, `shellcheck`, `hadolint` | pass |
| CI | See section 8. |

## 2. Demo, run by me

The Compose example `images/nginx/compose.monitor.yaml`, then `tools/mix.sh … 70 30`. The test `test_monitor.py` reads the report as JSON:

```
hybrid:    70   70.0 %
classical: 30   30.0 %
groups:    X25519MLKEM768 70, secp384r1 30
top classical client: one /24 network, 30 connections, service "web"
certificate signatures: classical 100
verdict: not ready
pqtk_tls_handshakes_total{class="hybrid",group="X25519MLKEM768",tls_version="1.3"} 70
```

A report on real lines of all four images (`tests/fixtures/logs/mixed.log`), one shot:

```
$ pqtk-monitor report --input tests/fixtures/logs/mixed.log --since 2026-12-01
total: 24
  hybrid              9   37.500%
  pq                  0    0.000%
  classical           9   37.500%
  unknown             6   25.000%
  unknown, reason no_group: 6
groups:
  X25519MLKEM768         hybrid              9
  secp384r1              classical           9
  unknown                unknown             6
verdict: not ready: the data covers 1 of the 14 days of the window (data start 2026-12-04)
```

The nine classical lines have three spellings (`secp384r1`, `SECP384R1`, `P-384`) and count as one group. The six unknown lines are from `pqtk-caddy`.

## 3. Tasks and proof

| Task | Requirement | Test that proves it | Result |
|---|---|---|---|
| M5.1 Parser, aliases, `unknown` | MON-R1, R10, R14, R15 | Rust unit tests with real lines of each image (`tests/fixtures/logs/`). 20,000 changed lines and every cut of a line: no panic. | pass |
| M5.2 Stock nginx, HAProxy, Envoy | MON-R2 | `test_monitor.py`: the official images with the log format that `pqtk-config` prints; the monitor counts 7 hybrid and 3 classical. | pass |
| M5.3 Address truncation, keyed hash | MON-R7 | `reports.rs`: no table of the store holds a full address in the default mode. A hybrid client is not stored at all. | pass |
| M5.4 Store, file reader, rotation | MON-R8 | `cli.rs`: 100,000 lines across two renames and one copy-truncate: the count is exact. A restart continues at the saved position. | pass |
| M5.5 Prometheus endpoint | MON-R3, R4 | One million clients give 10 series. 5,000 made-up group names give one `unknown` series. The default address is 127.0.0.1. | pass |
| M5.6 `report`, verdict | MON-R5, R6, R13 | The verdict flips at the threshold (2 of 2002 is ready; 3 of 2003 is not) and at the window edge (day 14 and day 13). Table, JSON, CSV. | pass |
| M5.7 Replay test | Validation | The Compose example: 70 hybrid and 30 classical give 70% and 30%. | pass |
| M5.8 Throughput | MON-R9 | `throughput.rs`, in CI, with a gate at 40,000 lines per second. | pass |
| M5.9 Run modes | MON-R12 | The sidecar in the Compose example; batch mode on a file and on standard input. A systemd unit file exists; it is not tested on a systemd host. | pass, with one gap |
| M5.10 Recipes, dashboard, alerts | MON-R11 | `test_recipes.py`: Vector 0.63.0 and Fluent Bit 5.2.1 count the fixture log and equal the monitor's totals. `promtool` accepts the four alert rules. A unit test lints the dashboard. | pass |
| M5.11 Certificate signature class | MON-R16 | `pqtk-nginx` with an ECDSA certificate reports 100% `classical`; with ML-DSA-65, 100% `pq`. A stock log reports "not available". | pass |
| M5.12 Zeek | MON-R17 | Zeek 9.0.2 watches the wire next to `pqtk-nginx`; the Zeek report equals the proxy-log report, in JSON and TSV. | pass |
| M5.13 `exposure` | MON-R18 | Three services in a fixed data set; two real services (`pqtk-haproxy` and `pqtk-nginx`), one with classical traffic: the report lists exactly that one. The limit line is in table, JSON, and CSV. | pass |

## 4. `crypto-change-review`

No open "no".

- **No new cryptography.** The monitor reads text. The keyed hash is `aws_lc_rs::hmac`. The image change reads a certificate with `x509-cert`; it verifies nothing.
- **Policy.** No group list changes. The monitor and both recipes read classes from `profiles.toml`; a unit test compares the recipe tables with it.
- **Proof.** The image tests still pass with the new log field. An unknown line never counts as hybrid; five tests cover that rule.
- **Facts.** Zeek's field and names are tested and dated in spec 06.
- **Keys.** The hash key comes from a file and never goes to the output. The store holds no raw line.
- **Supply chain.** New crate: `rusqlite` 0.41 with bundled SQLite. Version 0.37 had advisory RUSTSEC-2026-0459; `cargo deny` found it, and 0.41 has the fix. `deny.toml` now allows the Zlib license (crate `foldhash`). Four new pinned test images: Zeek, Vector, Fluent Bit, Prometheus.
- **Claims.** `docs/monitor.md` says that the monitor proves nothing by itself and that requests are counted, not connections, in `http` mode.

## 5. Bugs that the tests found

| Bug | Fix |
|---|---|
| `pqtk-haproxy` wrote plain text to stdout at each reload ("Proxy pqtk_tls stopped"). The earlier reload test did not read stdout after a reload. | A filter in the entrypoint sends each line that does not start with `{` to stderr. The reload test now parses all stdout lines. |
| `pqtk-probe cert` failed on a file with a certificate chain. That stopped `pqtk-nginx` in the ACME example. | The command reads the first certificate. Three unit tests. |
| The file reader could change to the new file before it read the last lines of the old file. | It reads the old file once more after it sees the rotation. |
| A report failed while `run` wrote the store. | A report opens the store read-only, with a wait time. |
| The verdict compared a rounded share with the threshold. | It compares the exact share. |

## 6. Spec changes, differences, and facts not verified

Spec changes:

| ID | Change |
|---|---|
| **PRB-R21** (new) | `pqtk-probe cert <file>` prints the algorithms and the strength of a certificate file. |
| **IMG-R13** (changed) | At a reload the image renders the config again, so `tls_cert_sig` follows the new certificate. |
| Spec 01, logging | New field `tls_cert_sig`. New variable `PQTK_ACCESS_LOG_FILE` (`pqtk-nginx` and `pqtk-envoy`). The HAProxy stdout filter. |
| **MON-R8** (changed) | States the two rotation limits. |
| Spec 06, design | The commands, the rules of the count, the verdict rule (unknown blocks it), and the Zeek facts. |
| Spec 02 | The fragments of nginx, HAProxy, and Envoy now print the JSON log format that the monitor reads. |

Differences from the plan:

- **"Native parsers" are one parser.** The documented log format for a stock proxy is the same JSON line as the images.
- **The replay test uses `curl`, not `pqtk-probe`.** In `http` mode a proxy logs a request, and the probe makes a handshake with no request.
- **The fuzz targets are unit tests** with changed and cut lines, as in M2. `cargo-fuzz` needs a nightly toolchain.
- **`PQTK_ACCESS_LOG_FILE` exists for two images only.** HAProxy cannot write a log file. Caddy sends its access log to one target only (tested).
- **`pqtk-envoy` now writes its log each second.** Stock Envoy holds lines for up to 10 seconds.
- **The verdict treats `unknown` like `classical`.** The spec said "classical share". An unknown connection is not proof.

Not verified:

- The systemd unit file on a systemd host.
- Zeek versions other than 9.0.2, and a Zeek log with resumed sessions.
- `run --input -` (a pipe from `docker logs -f`) as a long-running mode. The same code reads standard input in the batch tests.
- The Vector and Fluent Bit recipes on a file that rotates.
- The Grafana dashboard in a real Grafana. A unit test checks its structure and its metric names.
- The default threshold of 0.1%. It is a first value (spec 06, open question 1).

## 7. What I need from you

1. **The verdict rule.** "Ready" needs the classical share and the unknown share under the threshold. With `pqtk-caddy`, every line is unknown, so the verdict never says "ready" from its log. Say "ok" or give me the rule you want.
2. **The Zlib license** is now in the allow list of `deny.toml`. Say "ok" or tell me to find another way.
3. **M6.** The next milestone is release, signing, and automation. It publishes images and binaries to registries. I will ask before each step that publishes something. Say "go" and I start with the steps that publish nothing.

## 8. CI

Run 47297361622 on commit `020de93` passed all six jobs: `lint`, `unit`, `e2e` on arm64, `e2e` on x86_64, `macos`, and `crosscheck`.
It is also the first complete run after the rename to `pqtk-`. Run 47292298343, on a commit of the other session that holds the rename, passed also.
The throughput step in the `unit` job printed 773,653 lines per second on the CI runner.
