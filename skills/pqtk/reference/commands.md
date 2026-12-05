# PQTK commands

Run `<tool> --help` when you have not seen a tool's options in this session. The toolkit changes; this page can be behind it.

## Contents

- [Check an endpoint: `pqtk-probe`](#check-an-endpoint-pqtk-probe)
- [A plain-words verdict: `pqtk-check`](#a-plain-words-verdict-pqtk-check)
- [Settings for a server: `pqtk-config`](#settings-for-a-server-pqtk-config)
- [A proxy in front of a service](#a-proxy-in-front-of-a-service)
- [Count classical clients](#count-classical-clients)
- [The openssl fallback](#the-openssl-fallback)

## Check an endpoint: `pqtk-probe`

```
pqtk-probe tls <host:port> [--mode default|pq-only|classical-only] [--json]
pqtk-probe check <host:port> --profile pq-required|compat|cnsa [--json]
pqtk-probe ssh <host:port> [--json]
pqtk-probe profile <name> [--server nginx|haproxy|caddy|envoy]
```

Use `--json` when you will read the result yourself. Use the text output when the user will read it.

**The usual first command:**

```bash
pqtk-probe check example.com:443 --profile pq-required --json
```

`check` has no default profile: you name it. `pq-required` is the routine choice. Use `--profile compat` only when the user chose `compat` for old clients.

`check` makes several handshakes: a modern client (`default`), one per classical key share (the preference test), and handshakes that the server must refuse: `aes128-tls13`, `aes128-tls12` under `compat`, and `classical-only` under `pq-required` and `cnsa`.
Under `compat` it makes no `classical-only` handshake. Run `tls --mode classical-only` yourself to see which group an old client gets.

| Mode of `tls` | The client offers | The question |
|---|---|---|
| `default` | Hybrid, then PQ, then classical | What does a modern client get? |
| `pq-only` | Hybrid and PQ only | Does the server support PQ at all? |
| `classical-only` | Classical only | Does the server refuse classical clients? |

Useful options for `tls` and `check`:

| Option | Use it when |
|---|---|
| `--sni NAME` | The target is an IP address or a load balancer, and the certificate is for another name. |
| `--verify-cert [--ca-file PATH]` | The user also wants the certificate chain validated. Off by default: the probe's purpose is the key exchange. |
| `--timeout SECONDS` | The host is slow. Default 10. |
| `--allow-aes128-tls13` | The server is Caddy, Traefik, or Envoy. They cannot refuse AES-128 in TLS 1.3. The flag reports it as a finding and not a failure. No effect under `cnsa`. |
| `--require-cert classical` or `pq` | The user wants a `weak` certificate to fail the check. A pass with `classical` does not mean that the certificate is safe. |
| `--cross-check [--openssl PATH]` | The user needs the groups in `not_tested` covered. Needs a local OpenSSL 3.5 or later. |

Exit codes: `0` pass, `1` policy failure, `2` connection or protocol error, `64` usage error.

In CI the exit code is the contract:

```bash
pqtk-probe check staging.example.com:443 --profile pq-required --json > probe-result.json
```

## A plain-words verdict: `pqtk-check`

```
pqtk-check <domain> [--ports 443,22] [--json]
```

It wraps the probe and prints one verdict line per topic, with a status: `GOOD`, `NOTE`, `EXPECTED`, `ACTION`, `UNKNOWN`.
Use it when the user is not a TLS specialist. If it is not installed, run the probe and write the same kind of verdict yourself, from [results.md](results.md).

## Settings for a server: `pqtk-config`

```
pqtk-config detect [--ssh user@host]
pqtk-config generate --server <name> --server-version <v> --tls-lib <lib> --tls-lib-version <v> --profile <p> [--format fragment|json|full]
pqtk-config explain <group>
pqtk-config matrix
```

In a PQTK checkout, prefix with `uv run`.
`generate` with no `--profile` gives `pq-required`. `--profile compat` is an explicit choice of the user, for old clients.

1. **Find the versions.** `pqtk-config detect` reads nginx, HAProxy, Caddy, and Apache httpd on this host and prints the `generate` command for each. `detect --ssh user@host` reads a remote host through the user's own `ssh` client. Ask before you connect to a remote host.
2. **Generate.** The fragment goes to stdout. Warnings and the verify command go to stderr. Show both to the user.
3. **Place it.** Each fragment starts with a comment that says where it goes. Follow it; the place matters (see the nginx row below).
4. **Prove it.** Run the verify command that the tool printed.

| `--server` | `--tls-lib` | Profiles | Where the fragment goes |
|---|---|---|---|
| `nginx` | `openssl` | all three | The `http` block. In a non-default `server` block, `ssl_ecdh_curve` has no effect and nginx prints no warning. |
| `haproxy` | `openssl` | all three | The `global` section |
| `apache` | `openssl` | all three | The server config, outside every virtual host |
| `caddy` | `go` | `compat`, `pq-required` | A `tls` block |
| `traefik` | `go` | `compat`, `pq-required` | The TLS option named `default`. `--format full` gives complete files. |
| `envoy` | `boringssl` | `compat`, `pq-required` | A YAML object. `--format full` gives a complete bootstrap file. |

Three outcomes for a version:

| The tool | Meaning |
|---|---|
| Prints the fragment | The versions are in the tested range. |
| Prints the fragment with "not verified" | The version is below the tested range. Tell the user, and treat the probe result as the only proof. |
| Refuses, exit code 1 | The TLS library has no hybrid group. The message names the minimum. |

The `/` in an OpenSSL group list (`X25519MLKEM768:SecP256r1MLKEM768/secp384r1`) is correct. It separates tiers, so the server prefers a hybrid group over a classical key share. Do not "fix" it to `:`.

## A proxy in front of a service

A PQTK proxy image is the official proxy image plus a TLS policy and a startup self-test. The application does not change.
Images: `pqtk-nginx`, `pqtk-haproxy`, `pqtk-caddy`, `pqtk-envoy`. Prefer `pqtk-nginx` or `pqtk-haproxy`: they apply every profile and the full cipher policy, and they log the negotiated group.

In a PQTK checkout, each image has a Compose example:

```bash
docker compose -f images/nginx/compose.yaml up -d
docker compose -f images/nginx/compose.yaml logs pqtk-nginx | grep -E 'self-test|limit'
```

Some hosts have the `docker-compose` program and not the `docker compose` plugin. The arguments are the same.
For a container that already runs, `docker logs <container> 2>&1 | grep -E 'self-test|limit'` gives the same lines.

The settings that matter first (the same in every image):

| Variable | Default | Meaning |
|---|---|---|
| `PQTK_BACKEND` | required | `host:port`, or `unix:/absolute/path` |
| `PQTK_PROFILE` | `pq-required` | `pq-required`, `compat`, `cnsa`. `compat` is an explicit choice for old clients. |
| `PQTK_CERT`, `PQTK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | Must be readable by uid 101 |
| `PQTK_LISTEN` | `8443` | The TLS port, above 1024 |
| `PQTK_BACKEND_TLS` | `off` | `off`, `on`, `verify`. Protects the proxy-to-backend hop. |
| `PQTK_FALLBACK_GROUPS` | from the profile | `compat` only. The classical fallback list. Empty removes it. |

The image README has the full list. Read it before you write a Compose file for the user: `images/<proxy>/README.md`.

At startup the container prints one `self-test PASS` line and one `limit:` line per active limit. Show the user the limit lines; they are part of the result.
If the self-test fails, the container stops. That is by design.

Check from inside the container, then from outside:

```bash
docker compose -f images/nginx/compose.yaml exec pqtk-nginx pqtk-probe check 127.0.0.1:8443 --profile pq-required
```

Name the profile that the container runs (`PQTK_PROFILE`, default `pq-required`).

Inside the container, the target is the container's own port (`PQTK_LISTEN`, default 8443), not the port that the host publishes.
The self-test proves the local listener only. A load balancer in front of the container is another endpoint; probe that from outside too, with a probe on the host or on another machine.

## Count classical clients

Each proxy image writes one JSON line per request on stdout, with `tls_group`, `tls_version`, `tls_cipher`, `client_addr`, and `service`.

With the monitor:

```bash
pqtk-monitor report --since 7d
pqtk-monitor exposure --since <date>
```

Without it, count the groups in a log file yourself:

```bash
jq -r '.tls_group // "null"' access.log | sort | uniq -c | sort -rn
```

A line with a classical `tls_group` is a connection with no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.
Map the spellings before you add them up: nginx prints `secp384r1` (and `prime256v1` for `secp256r1`), HAProxy prints upper case (`SECP384R1`), and Envoy prints `P-384`.
`pqtk-caddy` cannot log the group; its lines have `"tls_group": null`. Count those as unknown, never as hybrid.

## The openssl fallback

Use this only when no PQTK tool is available. It needs OpenSSL 3.5 or later; check with `openssl version`.

```bash
openssl s_client -connect example.com:443 -servername example.com -brief </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Peer Temp Key|Protocol version|Ciphersuite'
```

The output has two formats, by group type:

- A hybrid or PQ group: `Negotiated TLS1.3 group: X25519MLKEM768`
- A classical group: `Peer Temp Key: ECDH, secp384r1, 384 bits` or `Peer Temp Key: X25519, 253 bits`

No "Negotiated" line means a classical handshake, not "no result". Search for both lines.

The preference test, by hand (a client that sends a classical key share first):

```bash
openssl s_client -connect example.com:443 -groups secp384r1:X25519MLKEM768 -brief </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Peer Temp Key'
```

A hybrid result means the server prefers the hybrid group. A `secp384r1` result means it does not.

Say in your report that this check is weaker than `pqtk-probe check`: it is one or two handshakes, with no refusal tests and no cipher tests.
