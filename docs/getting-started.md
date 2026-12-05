# Getting started

This page takes you from nothing to a proven hybrid key exchange.
It has three parts: run a proxy image, check an endpoint, and make settings for a server that you keep.

You run each tool from this repository.

## Before you start

| You need | For |
|---|---|
| This repository | Everything |
| Docker with Compose | The proxy images |
| `uv` and Python 3.12 or later | The config generator |
| Rust 1.100 (optional) | A probe binary on your own machine |

## Part 1: Run a proxy image

The image is the official nginx image with one added layer.
It ends TLS with a hybrid group and sends each request to your backend.

### 1. Start the example

```
docker compose -f images/nginx/compose.yaml up -d
```

The example starts three containers: one makes a test certificate, one is a sample backend, and one is `pqtk-nginx`.
It listens on `127.0.0.1:8443`.

### 2. Read the proof

```
docker compose -f images/nginx/compose.yaml logs pqtk-nginx | grep -E 'self-test|limit'
```

```
pqtk-nginx: self-test PASS: nginx/1.31.10, OpenSSL 3.5.9, profile pq-required, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
pqtk-nginx: limit: the certificate is weak (key: ECDSA P-384, 384 bits; signature: ecdsa-with-SHA256). See docs/certificates.md.
```

The first line is the result of real handshakes against the listener. The image made them before it reported success.
Each `limit` line names one thing that the image does not protect. Read them; they are not errors.
The second line is about the test certificate of the example. [Certificates](certificates.md) explains it.

The example sets no `PQTK_PROFILE`, so the image uses the default profile, `pq-required`. It refuses every classical handshake.

### What happens at startup

```mermaid
sequenceDiagram
    participant E as Entrypoint
    participant P as Proxy
    participant T as pqtk-probe
    E->>E: Check the settings. Render the config from the profile.
    E->>P: Validate the config with the check command of the proxy
    E->>P: Start
    E->>T: Run the check against the local listener
    T->>P: Real TLS handshakes
    P-->>T: Negotiated group, cipher suite, alerts
    alt The check proves the profile
        T-->>E: Exit code 0
        E->>E: Print the self-test line and each limit line
    else The check does not prove the profile
        T-->>E: Exit code 1 or 2, with the reason
        E->>P: Stop
        E->>E: Exit with a non-zero code
    end
```

If the self-test cannot prove the profile, the container stops. It does not serve traffic with a policy that it could not confirm.

### 3. Send a request and read the log

```
curl -k https://localhost:8443/
docker compose -f images/nginx/compose.yaml logs pqtk-nginx | grep tls_group
```

Each request gives one JSON line. The field `tls_group` is the negotiated group of that connection:

```
{"time":"2026-12-04T07:11:58+00:00","service":"e3ee59ebe6c0","client_addr":"172.20.0.1","tls_version":"TLSv1.3","tls_group":"X25519MLKEM768","tls_cipher":"TLS_AES_256_GCM_SHA384","method":"GET","path":"/","status":200}
```

Look at `tls_group` in this line: `X25519MLKEM768`. That is a hybrid group.
(`service` is the container host name here. Set `PQTK_SERVICE` to give it a name.)
You get this line from a `curl` built on OpenSSL 3.5 or later.
A `curl` with an old TLS library has no hybrid group. The default profile refuses it: the handshake fails, and the log has no line for it.
Under `compat`, that client gets the classical fallback, and the log line shows `secp384r1`. `compat` is an explicit choice.
This is the reason for the log field: under `compat`, you can see each connection that is not protected.

### 4. Use your own certificate and backend

Replace the `certs` and `backend` services of the example with your own. The settings that matter first:

| Variable | Default | Meaning |
|---|---|---|
| `PQTK_BACKEND` | required | The backend address: `host:port`, or `unix:/absolute/path`. |
| `PQTK_PROFILE` | `pq-required` | `pq-required`, `compat`, or `cnsa`. `compat` is an explicit choice for old clients. |
| `PQTK_CERT`, `PQTK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | The certificate and key. The user with uid 101 must be able to read both. |
| `PQTK_LISTEN` | `8443` | The TLS port. |

[The proxy images](proxy-images.md) has every setting. To use HAProxy, Caddy, or Envoy, use `images/haproxy/compose.yaml`, `images/caddy/compose.yaml`, or `images/envoy/compose.yaml`.

### 5. Stop the example

```
docker compose -f images/nginx/compose.yaml down -v
```

## Part 2: Check an endpoint

The probe makes real handshakes and reports what the server selected.

### The probe in the image

Each proxy image holds the probe. With the example of Part 1 in operation:

```
docker compose -f images/nginx/compose.yaml exec pqtk-nginx pqtk-probe check 127.0.0.1:8443 --profile pq-required
```

```
PASS: 127.0.0.1:8443 against the profile pq-required
target: 127.0.0.1:8443
mode: default
ok: true
tls_version: 1.3
negotiated_group: X25519MLKEM768
group_class: hybrid
cipher_suite: TLS_AES_256_GCM_SHA384
hello_retry: false
cert_strength: weak
server_prefers_hybrid: true
  key share X25519: X25519MLKEM768
  key share secp256r1: X25519MLKEM768
  key share secp384r1: X25519MLKEM768
...
finding: the certificate strength is weak (key ECDSA P-384, signature ecdsa-with-SHA256): the key or the hash is weak against the attacks of today (below RSA 3072 or P-384 with SHA-384)
accepts_aes128: false
not_tested: SecP384r1MLKEM1024, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192, secp521r1
```

(The output is shortened.) Read it like this:

- `negotiated_group` is the group of a completed handshake. It is the proof.
- `server_prefers_hybrid: true` means: the server selects the hybrid group also when the client sends a classical key share first.
- `finding` lines are facts that you must know. They do not fail the check.
- `not_tested` lists the groups that this probe cannot offer. The probe never reports a pass for something that it did not test.

A server that runs `compat` fails the same check:

```
FAIL: 127.0.0.1:8443 against the profile pq-required
failure: the server completed the classical-only handshake with the group secp384r1 (TLS 1.3); a classical handshake is not permitted by the profile pq-required
```

The exit code is 1. That server accepts a classical client, and `pq-required` does not permit that.

### The probe on your machine

Build it with Rust:

```
cargo build --release -p pqtk-probe
target/release/pqtk-probe tls example.com:443
target/release/pqtk-probe check example.com:443 --profile pq-required
target/release/pqtk-probe ssh example.com:22
```

[The probe](probe.md) explains each command, the JSON output, and the exit codes.

## Part 3: Make settings for a server that you keep

If you cannot add a container, keep your server and change its TLS settings.

### 1. Find your versions

```
uv run pqtk-config detect
```

`detect` reads the versions of nginx, HAProxy, Caddy, and Apache httpd on this host. It prints the `generate` command for each. The command names no profile, so it gives the default, `pq-required`.

### 2. Generate the fragment

```
uv run pqtk-config generate --server nginx --server-version 1.31.10 \
  --tls-lib openssl --tls-lib-version 3.5.9
```

```
# pqtk-config 0.1.0, profile pq-required, data 2026-12-04.
# For nginx 1.31.10 with openssl 3.5.9.
# Put these lines in the `http` block. nginx ignores `ssl_ecdh_curve` in a
# `server` block that is not the default server of its listen socket (tested).
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
ssl_prefer_server_ciphers on;
```

(The output is shortened. The full fragment also has a log format for the negotiated group.)

For old clients, add `--profile compat`. That is an explicit choice. The fragment then has this comment and this group list:

```
# Classical fallback is ON (secp384r1). These connections, and every TLS 1.2 connection, have no protection against an attack on classical key exchange.
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768/secp384r1;
```

Look at the `/` in that group list. It is not a typing error. [Concepts](concepts.md#the-preference-trap) explains why it matters.

If your TLS library has no hybrid group, the tool refuses. It prints the version that you need, and exits with code 1.

### 3. Load it and prove it

Load the fragment into your server. Then run the command that the tool printed:

```
pqtk-probe check your-host:443 --profile pq-required
```

A fragment that looks right is not proof. The check is.

[The config generator](config-generator.md) has every server, the output formats, and the limits.

## Next steps

- Select a profile with intent: [Profiles](profiles.md).
- Know what you did not fix: [Limits and security notes](limits.md).
- Measure your real clients: [The fallback monitor](monitor.md).
- Keep the fix: [The CI gate](ci-gate.md).
- Run the probe from outside your network also. A load balancer in front of the proxy can end TLS with a classical group.
