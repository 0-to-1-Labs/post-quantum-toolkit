# The config generator: `dk-config`

`dk-config` prints the TLS settings for a server that you run yourself.
You give it the server, the versions, and a profile. It prints a config fragment, the warnings, and the command that proves the result.

The `dk-` name is a placeholder. The tool is not released yet; run it from this repository.

## Quick start

```
uv run dk-config detect
uv run dk-config generate --server nginx --server-version 1.31.10 \
  --tls-lib openssl --tls-lib-version 3.5.9 --profile compat
```

`detect` reads the versions of nginx, HAProxy, Caddy, and Apache httpd on this host, and prints the `generate` command for each.
`detect --ssh user@host` reads a remote host through your `ssh` client, with your own SSH configuration. The tool stores no credential.

The fragment goes to stdout. Warnings and the verify command go to stderr. So this works:

```
uv run dk-config generate ... > /etc/nginx/conf.d/00-tls.conf
```

Each fragment starts with a comment that says where to put it.

## Servers and profiles

| Server | `--server` | `--tls-lib` | Profiles | Output |
|---|---|---|---|---|
| nginx | `nginx` | `openssl` | all three | Lines for the `http` block |
| HAProxy | `haproxy` | `openssl` | all three | Lines for the `global` section |
| Apache httpd | `apache` | `openssl` | all three | Lines for the server config |
| Caddy | `caddy` | `go` | `compat`, `pq-required` | Lines for a `tls` block |
| Traefik | `traefik` | `go` | `compat`, `pq-required` | A YAML object; `--format full` gives two complete files |
| Envoy | `envoy` | `boringssl` | `compat`, `pq-required` | A YAML object; `--format full` gives a complete bootstrap file |

`docs/support-matrix.html` has the full table, made from the data. `docs/examples/` has one full example for Envoy and for Traefik.

The profiles are the same as in the proxy images: `compat` (hybrid first, a classical fallback), `pq-required` (hybrid only, TLS 1.3 only), and `cnsa` (`MLKEM1024` first, AES-256-GCM only; a best effort, not a compliance claim).

## What the tool does with your versions

| Your versions | Result |
|---|---|
| In the tested range | The fragment. |
| Below the tested range | The fragment, and the warning "not verified". The tool names the lowest tested version. Test the result. |
| A TLS library with no hybrid group (OpenSSL before 3.5.0, Go before 1.24) | A refusal with exit code 1. The message names the version that you need. |

The tested range starts at the lowest version that this project tested. It is not the true minimum of the server.

## Prove the result

A fragment that looks right is not proof. After you load it, run the verify command from the output:

```
dk-probe check your-host:443 --profile compat
```

The check makes real handshakes. It fails when the server negotiates a classical group with a modern client, when it prefers a classical key share over a hybrid group, or when it accepts AES-128.

## Limits

- The tool makes the TLS fragment only. It does not edit a live server.
- A fragment gives post-quantum key exchange. It does not change your certificate, and it does not make a system compliant with a standard.
- Under `compat`, old clients connect with a classical group. Those connections have no PQ protection. Each `compat` fragment says so in a comment.
- **Caddy, Traefik, and Envoy accept `TLS_AES_128_GCM_SHA256` in TLS 1.3, and no setting changes that.** The tool warns, sets the TLS 1.2 list only, and refuses `cnsa` for these servers.
- **Caddy, Traefik, and Apache httpd cannot log the negotiated group.** The tool warns.
- **nginx:** `ssl_ecdh_curve` works only in the `http` block or in the default `server` of a listen socket. In another `server` block it has no effect, and nginx prints no warning. Put the fragment in the `http` block.
- **Traefik:** use the TLS option with the name `default`. Traefik applies another name only to a client that sends a server name from a `Host` rule.
- **Apache httpd:** the fragment is tested in the server config, outside every virtual host. One virtual host with other values is not tested.
- `detect` reports the `openssl` program for Apache httpd. Confirm that `mod_ssl` loads the same library.
- The data is from 2026-12-04. The tool warns when an entry is older than 90 days.
- The tool makes no network connection. The one exception is `detect --ssh`, which starts your `ssh` client.
