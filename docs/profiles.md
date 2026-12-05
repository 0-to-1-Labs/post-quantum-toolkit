# Profiles

A **profile** is a named TLS policy. Every tool in the toolkit uses the same three profiles.
One data file, `profiles.toml`, holds them. One change there updates every tool.

![The three profiles: compat, pq-required, and cnsa](assets/profiles.svg)

## The three profiles

| Profile | TLS groups, in order | Minimum TLS | Cipher suites | Use |
|---|---|---|---|---|
| `pq-required` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | 1.3 | AES-256-GCM, ChaCha20-Poly1305 | The default. Refuse every classical handshake. |
| `compat` | `X25519MLKEM768`, `SecP256r1MLKEM768`, then `secp384r1` | 1.2 (1.3 preferred) | AES-256-GCM, ChaCha20-Poly1305 | Your explicit choice, for old clients. PQ for modern clients. Old clients connect with no protection of the key exchange. |
| `cnsa` | `MLKEM1024`, then `SecP384r1MLKEM1024` | 1.3 | AES-256-GCM only | The nearest match to CNSA 2.0. |

No profile permits AES-128, a CBC suite, a suite with SHA-1, TLS 1.0, or TLS 1.1.

The default profile of every tool is `pq-required`. A tool applies `compat` only when you name it.

## Tiers

A profile is an ordered list of **tiers**. The server must use a group from the first tier that has a common group with the client.
This holds also when the client sends a key share for a later tier only.

For `compat`, tier 1 is the hybrid groups and tier 2 is the fallback list.
So a client that supports a hybrid group always gets one. Only a client with no hybrid group gets the fallback.

On an OpenSSL-based server, the tiers need the `/` separator. [The preference trap](concepts.md#the-preference-trap) explains why.

A server that does not support a group in the list omits that group. A tool never renders an empty first tier; it refuses.

## Select a profile

```mermaid
flowchart TD
    a{"Must you serve an old client<br/>that offers no hybrid group?"}
    a -- "Yes. You accept that those<br/>connections are not protected." --> compat["compat"]
    a -- No --> c{"Do you need the nearest match<br/>to CNSA 2.0?"}
    c -- No --> pq["pq-required"]
    c -- Yes --> d{"Is the server nginx, HAProxy,<br/>or Apache httpd?"}
    d -- Yes --> e{"Do your clients offer MLKEM1024<br/>or SecP384r1MLKEM1024?"}
    d -- No --> pq
    e -- Yes --> cnsa["cnsa"]
    e -- "No, or not sure" --> pq
```

Start with `pq-required`. It is the default. Select `compat` only when you must serve an old client that offers no hybrid group.
Under `compat`, an old client can still connect when it has TLS 1.2, a cipher suite of the profile, and `secp384r1`. That connection is not protected.

> A client that offers only `X25519` or `secp256r1` cannot connect under `compat` with the default fallback list. See [the fallback list](#the-fallback-list-in-compat).

## `compat`

`compat` is not the default. It is your explicit choice, for old clients.
`compat` gives a hybrid group to each client that supports one. It gives `secp384r1` to each client that does not.

**Limit:** a connection with the fallback group, and every TLS 1.2 connection, has no protection against an attack on classical key exchange. Each tool says so:

- The image prints `limit: classical fallback is ON (secp384r1): these connections have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.` at startup.
- The generator puts this comment in the fragment: `# Classical fallback is ON (secp384r1). These connections, and every TLS 1.2 connection, have no protection against an attack on classical key exchange.`
- The access log shows the group of each connection in `tls_group`.

### The fallback list in `compat`

The default fallback is `secp384r1` only. The default excludes `X25519` and `secp256r1` as standalone groups.
The reason is compatibility, not security: `secp384r1` is the CNSA 1.0 choice, and old client fleets follow those rules.
Every classical group has the same standing: none protects the key exchange. A larger curve is not safer.

The list is a setting. In a proxy image:

| `PQTK_FALLBACK_GROUPS` | Result |
|---|---|
| not set | The fallback is `secp384r1`. |
| `secp384r1:X25519` | The fallback has two groups. |
| empty value | No fallback. The server refuses classical clients. |

The setting changes the fallback tier only. It cannot remove or change the hybrid tier.
The image stops before it listens when the value names a group that is not a known classical group, or a group that the proxy does not support.

## `pq-required`

`pq-required` is the default profile of every tool. It has no classical group. A client with classical groups only gets a TLS alert (`handshake_failure`, alert 40).
It needs TLS 1.3, because the hybrid groups exist in TLS 1.3 only.

`pqtk-probe check --profile pq-required` makes a classical-only handshake and fails when the server completes it.

## `cnsa`

`cnsa` puts pure `MLKEM1024` first, in its own tier. The hybrid `SecP384r1MLKEM1024` is the second tier, for a client with no pure ML-KEM.
It permits `TLS_AES_256_GCM_SHA384` only.

Read these limits before you use it:

- **It makes no compliance claim.** It is a best effort. A pass from `pqtk-probe check --profile cnsa` is not a CNSA 2.0 compliance claim.
- The CNSA 2.0 TLS profile is an Internet-Draft (`draft-becker-cnsa2-tls-profile-06`). The IETF does not endorse it, and it can change.
- That draft accepts `MLKEM1024` only. A connection with the hybrid `SecP384r1MLKEM1024` does not match the draft.
- That draft requires an ML-DSA-87 certificate. A public CA cannot issue one today. So no public site can meet the draft today.
- A default OpenSSL 3.5 client fails against a `cnsa` server: it does not offer `SecP384r1MLKEM1024` by default. Browser behavior against `cnsa` is not verified.
  <!-- TODO: confirm this for the new tier order (MLKEM1024 first). The spec recorded it before the order changed on 2026-12-04. -->
- The probe cannot offer `SecP384r1MLKEM1024`. Under `cnsa` it proves `MLKEM1024` only, and it lists the other group under `not_tested`. `--cross-check` tests it with a local `openssl`.

## Which server can apply which profile

![Support matrix for nginx, HAProxy, Apache httpd, Traefik, Caddy, and Envoy](assets/support-matrix.svg)

| Server | `compat` | `pq-required` | `cnsa` |
|---|---|---|---|
| nginx, HAProxy, Apache httpd | The full list | The full list | Yes |
| Traefik | The full list | The full list | No |
| Caddy | `X25519MLKEM768` + fallback | `X25519MLKEM768` only | No |
| Envoy | `X25519MLKEM768` + fallback | `X25519MLKEM768` only | No |

Why `cnsa` is not possible on Caddy, Traefik, and Envoy: they cannot limit the TLS 1.3 cipher suites, and `cnsa` permits no AES-128 suite.
A tool that cannot apply a profile refuses. It does not apply a weaker one. `pqtk-caddy` under `cnsa` stops before it listens:

```
pqtk-probe: refused: the server caddy cannot limit the TLS 1.3 cipher suites, and the profile cnsa permits no AES-128 suite
```

The group list that each server gets, in its own spelling:

| Server | `compat` |
|---|---|
| nginx, HAProxy | `X25519MLKEM768:SecP256r1MLKEM768/secp384r1` |
| Caddy | `x25519mlkem768:secp384r1` |
| Envoy | `X25519MLKEM768:P-384` |

Print a list yourself: `pqtk-probe profile compat --server caddy`. The command makes no connection.

## Move from `compat` to `pq-required`

`pq-required` is the default. If you run `compat` for old clients, plan the move to `pq-required`.
Until the move, each classical connection is not protected. The risk of the move is an old client that you did not know about.

```mermaid
flowchart LR
    a["Run compat"] --> b["Measure with<br/>pqtk-monitor"]
    b --> c{"Readiness verdict:<br/>ready for pq-required?"}
    c -- No --> d["Find the classical clients.<br/>Upgrade them."]
    d --> b
    c -- Yes --> e["Switch to pq-required"]
    e --> f["Prove it:<br/>pqtk-probe check<br/>--profile pq-required"]
```

1. While you run `compat`, send the access log to [the monitor](monitor.md).
2. Read the report: `pqtk-monitor report --since 7d`. It gives the share of classical handshakes and the top classical clients.
3. Upgrade those clients. The [client compatibility](client-compatibility.md) matrix shows the setting that each client needs.
4. Wait for the readiness verdict. By default it needs a classical share under 0.1% for 14 days. Make the window longer if you have slow clients: batch jobs, partners.
5. Switch to `pq-required`.
6. Run `pqtk-probe check <host:port> --profile pq-required`.
7. Add the profile to [the CI gate](ci-gate.md), so that a later change cannot remove it.

One limit: `pqtk-caddy` cannot log the group. Its log line has `"tls_group": null`, and the monitor counts it as `unknown`.
Use `pqtk-nginx`, `pqtk-haproxy`, or `pqtk-envoy` for this measurement, or give the monitor a Zeek log.
