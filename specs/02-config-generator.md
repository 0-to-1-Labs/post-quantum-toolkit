# 02 — Config generator

Prefix: `GEN`. Language: Python. Phase: 1. Depends on: none (shares `profiles.toml`).

## Problem

A team that cannot adopt a new container still needs the correct PQ settings for the server it runs.
The right directive differs per server, per server version, and per TLS library version.
Current guidance is spread across vendor posts that go out of date.

## Users

- An administrator who edits server configs by hand.
- Tools in this project that render configs (specs 01, 03, 04).

## Goals

- Produce a correct, minimal config fragment for a given server, version, TLS library, and profile.
- Tell the user plainly when their versions cannot do PQ, and what to upgrade.
- Keep the support data in one reviewed data file.

## Non-goals

- A full server config for nginx, HAProxy, Caddy, and Apache httpd. The tool produces the TLS fragment only.
  Exception (user decision, 2026-12-03): for Envoy and Traefik, `--format full` prints a complete minimal config, because a bare YAML fragment has no obvious place to go.
- Automatic edits to a live server. Spec 03 does that.

## Existing work

Mozilla archived its SSL Configuration Generator. Since 2026-05-28 the project lives at `tlsref/configurator` (MPL-2.0), with the data in `tlsref/data`.
Checked on 2026-12-02, by source read:

- Guidelines 6.0 put `X25519MLKEM768` first in `tls_curves` for the `modern` and `intermediate` profiles. It drops the group when OpenSSL is older than 3.5.
- It is a browser JavaScript application. It has no CLI, no library, and no API.
- It models one TLS library (OpenSSL). It has no Envoy template, no profile that refuses classical clients, and no source or date per data entry.
- The maintainer declined a PQ-only profile (tlsref #10). One person does most of the work, and outside pull requests wait for months.
- It joins groups with `:`, so its nginx, HAProxy, and Apache output has the preference problem from `00-context.md` section 4.2.1. Upstream issue tlsref #23 is open for this.

**Decision: build new.** The gap is large: language, profiles, provenance, and the failure mode all differ.
Contribute the small fixes upstream. See `upstream-gaps.md`, UG-4. Use the tlsref guidelines JSON as a cross-check in tests only.

## Design

### Inputs

```
pqtk-config generate --server nginx --server-version 1.29.3 \
  --tls-lib openssl --tls-lib-version 3.5.4 [--profile pq-required|compat|cnsa] [--format fragment|json|full]
pqtk-config detect            # read versions from the local host
pqtk-config detect --ssh user@host [--ssh-config FILE]   # read versions from a remote host
pqtk-config explain <group>   # describe a group or algorithm
pqtk-config matrix            # print the support matrix
```

### Data model

`support.toml` holds the support matrix. One entry per server and version range:

```toml
[[server]]
name = "nginx"
versions = ">=1.30.8"            # the lowest version tested, not the true minimum
requires = [{ lib = "openssl", versions = ">=3.5.9" }]
group_directive = "ssl_ecdh_curve"
group_separator = ":"
tier_separator = "/"             # OpenSSL 3.5 tuple syntax; see 00-context.md section 4.2.1
groups = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "secp384r1"]
log_variable = "$ssl_curve"
source = "specs/00-context.md#12-test-record-2026-12-02"
verified = "2026-12-02"
confidence = "tested"
```

A version range starts at the lowest version that a test covers.
`groups` is a table from the canonical group name to the server's own spelling (changed 2026-12-04; the first draft had a list). A group with no entry is not supported. The generator omits a profile group that the server lacks, and refuses when the first tier is empty.

Three cases for a version (2026-12-04):

| Case | What the tool does |
|---|---|
| The server and the library are in the tested range. | It prints the fragment. |
| A version is below the tested range, and not below a known minimum. | It prints the fragment with the warning "not verified", and names the lowest tested version. JSON has `"verified": false`. |
| The library is below `minimum`. | It refuses, with exit code 1, and names the minimum. |

`minimum` is a field of a `requires` entry. It needs its own source. Known minimums (P, read 2026-12-04): OpenSSL 3.5.0 (the `NEWS.md` of the 3.5 branch: "The default TLS supported groups list has been changed to include and prefer hybrid PQC KEM groups"); Go 1.24 (`go.dev/doc/go1.24`: "The new post-quantum X25519MLKEM768 key exchange mechanism is now supported"). BoringSSL has no known minimum here.
More fields per entry: `tls13_ciphers` (false when no setting changes the TLS 1.3 suites), `cipher_names` (`openssl` or `iana`), and `detect` (true when `detect` knows the server).

Exit codes of `pqtk-config`: 0 for output, 1 for a refusal, 64 for a usage error.

Tested values on 2026-12-02, for the first data file:

| Server | Directive | Tier separator | Log directive | Cipher settings (TLS 1.3; TLS 1.2) |
|---|---|---|---|---|
| nginx 1.30.8, 1.31.10 | `ssl_ecdh_curve` | `/` | `$ssl_curve` | `ssl_conf_command Ciphersuites`; `ssl_ciphers` |
| HAProxy 3.3.19, 3.4.9 | `curves` on `bind`; `ssl-default-bind-curves` | `/` | `%[ssl_fc_curve]` | `ssl-default-bind-ciphersuites`; `ssl-default-bind-ciphers` |
| Apache httpd 2.4.71 | `SSLOpenSSLConfCmd Groups` | `/` | None found | `SSLCipherSuite TLSv1.3 …`; `SSLCipherSuite …` (T, 2026-12-04: both refuse AES-128) |
| Caddy 2.11.9 | `curves` (lower-case names) | None; ordered list | None | None; `ciphers` |
| Traefik 3.8.0 | `curvePreferences` (`CurveP384` for P-384) | None; ordered list | None | None (T, 2026-12-04: it accepts AES-128 in TLS 1.3); `cipherSuites`, IANA names |
| Envoy 1.39.6 | `ecdh_curves` (`P-384` for P-384) | None; ordered list | `%DOWNSTREAM_TLS_GROUP%` | None; `cipher_suites` |

Traefik 3.8.0 accepts `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `CurveP256`, `CurveP384`, and `CurveP521`. It rejects `MLKEM1024` ("invalid CurveID") (T, 2026-12-04).

`profiles.toml` holds the profiles from `00-context.md` section 6.
Each data entry carries a source URL, a verification date, and a confidence level.

### Servers in version 1

nginx, HAProxy, Caddy, Envoy, Apache httpd, Traefik.
Later: Postfix, Dovecot, PostgreSQL, MySQL, Node.js, Java (JSSE), Go, Python, .NET.

### Output

- The config fragment, with a comment that names the profile, the tool version, and the data date.
  `--profile` has the default `pq-required` (changed 2026-12-04; `00-context.md` section 6). The library API has no default: the caller names the profile.
  Under `compat`, the comment says: "Classical fallback is ON (<list>). These connections, and every TLS 1.2 connection, have no protection against an attack on classical key exchange."
- A list of warnings: unsupported version, classical fallback present, entry older than 90 days.
- The exact command to verify the result (`pqtk-probe check ...`).

### Web form

A static page that runs the same logic in the browser (Pyodide, or a pre-rendered matrix).
The page is a local file in `docs/`. Hosting is the user's decision.

## Requirements

- **GEN-R1** The tool generates a TLS fragment for each version 1 server under each profile.
- **GEN-R2** The tool refuses to generate a PQ fragment for a version that cannot support it. It names the minimum version.
- **GEN-R3** Every matrix entry has a source URL, a verification date, and a confidence level.
- **GEN-R4** The tool warns when a matrix entry is older than 90 days.
- **GEN-R5** `detect` reads the server and TLS library versions from the local host for nginx, HAProxy, Caddy, and Apache.
- **GEN-R6** Generated fragments pass the server's own config check in CI, in a container of the stated version.
- **GEN-R7** Generated fragments, when loaded, pass `pqtk-probe check` for the profile in CI.
- **GEN-R8** `--format json` gives structured output for other tools.
- **GEN-R9** The fragment includes a logging directive for the negotiated group, where the server supports one.
- **GEN-R10** The tool is a pure Python package with no network access at run time. Exception: `detect --ssh` starts the system `ssh` client for the host the user names.
- **GEN-R11** A scheduled CI job re-tests every matrix entry against current upstream releases and opens an issue on a change. The job runs weekly. It pulls each upstream tag with no digest pin, runs the generator tests on a real server, and opens one issue per failed run.
- **GEN-R12** The tool has a library API: `generate(server, version, lib, lib_version, profile) -> Fragment`.
- **GEN-R13** A fragment for an OpenSSL-based server keeps the profile tiers: a server that loads it prefers a hybrid group over a fallback group for which the client sent a key share. CI proves it with a handshake.
- **GEN-R14** The tool omits a profile group that the server does not support, lists the omission as a warning, and refuses when the hybrid tier is empty.
- **GEN-R15** For Envoy and Traefik, the default output is the YAML object that holds the setting, and `--format full` gives a complete minimal config that the server loads unchanged. `docs/` holds one full example per server.
- **GEN-R16** `detect --ssh` reads the server and TLS library versions from a remote host. It runs read-only version commands through the system `ssh` client, with the user's own SSH configuration. It stores no credential. `--ssh-config FILE` names another SSH configuration file (the `-F` option of `ssh`).
- **GEN-R17** The fragment sets the profile's cipher list for TLS 1.3 and TLS 1.2 where the server has a setting. Where it has none (TLS 1.3 on Caddy, Traefik, Envoy), the tool prints a warning that names the limit, and it refuses a profile with `aes128_waiver = false` (`cnsa`). Tested directives: nginx `ssl_conf_command Ciphersuites` and `ssl_ciphers`; HAProxy `ciphersuites` and `ciphers`; Apache httpd `SSLCipherSuite`; Caddy `ciphers`; Traefik `cipherSuites`; Envoy `cipher_suites`.
- **GEN-R18** The group list and the cipher lists of a fragment equal the lists that `pqtk-probe profile --server` prints for the same server and profile. A CI test compares them for the four servers that have an image.
- **GEN-R19** The command line generates the `pq-required` profile when the user names no profile. `detect` prints a `generate` command with no `compat`.
- **GEN-R20** A fragment for `compat` holds a comment that names the fallback list and says that the fallback connections and every TLS 1.2 connection have no protection against an attack on classical key exchange. The JSON output holds the same text as a warning.
- **GEN-R21** `pqtk-config ssh-client` prints the `ssh_config` fragment of spec 07, Part 4 (SSH-R27) for the `ssh` binary of its host. It takes the algorithm classes from `profiles.toml`, writes no file, and makes no network connection (added 2026-12-06).

## Security requirements

- The tool never emits TLS 1.0, TLS 1.1, or an export cipher.
- `detect --ssh` passes the host to `ssh` as one argument, never through a shell. It rejects a host value that starts with `-`.
- A fragment with a classical fallback says so in a comment, in the words of GEN-R20.
- Data changes need a review and a passing CI run that tests the entry.

## Validation

- Unit tests for the version-range logic.
- Golden-file tests for each server and profile.
- The CI matrix from GEN-R6 and GEN-R7 is the real test. An entry with no passing test is not released.

## Upstream plan

- Offer PQ profiles to the Mozilla generator.
- Send documentation fixes to servers whose PQ docs are missing or wrong.

## Open questions

Answered on 2026-12-02 and moved into Design: the Mozilla generator question and the Apache httpd question (httpd 2.4.71 with OpenSSL 3.5.9 negotiates hybrid groups).

Answered by the user on 2026-12-03: Envoy and Traefik output (GEN-R15) and `detect` over SSH (GEN-R16).

1. Answered (T, 2026-12-04; nginx 1.31.10 and 1.30.8): **no.** On a shared listen socket, the group list of the default `server` applies to every name. `ssl_ecdh_curve` in another `server` block has no effect, and nginx prints no warning. The fragment comment tells the user to put the lines in the `http` block. See `upstream-gaps.md`, UG-10.
2. Answered (T, 2026-12-04; Traefik 3.8.0): a named TLS option applies only to a client that sends a server name that a router has in a `Host` rule. Every other client gets `tls.options.default`. With no host rule, Traefik logs an error and uses the default. The fragment targets `tls.options.default`.

## Facts to verify

`00-context.md` section 10, items 1, 3, 4, and 6, are done for the current official images. Still open:

- The minimum version of each server and TLS library that supports a hybrid group.
- Cipher directives for Apache httpd and Traefik: done (T, 2026-12-04).
- Whether `SSLOpenSSLConfCmd Groups` in one Apache virtual host applies to another name on the same port. Not tested. The fragment goes in the server config, outside every virtual host.
