# dk-nginx

The official nginx image with one added layer: a TLS policy, and a proof at startup.
The image ends TLS with a hybrid group and sends the request to your backend. Your application does not change.

Status: milestone M1. The `dk-` name is a placeholder.

## What you get

- nginx and OpenSSL from the official `nginx:mainline` image, pinned by digest. The image does not rebuild or patch them.
- The `compat` profile: hybrid groups first, then a classical fallback for old clients.
- A self-test at each start. It makes real TLS handshakes against the local listener and reads the negotiated group. It also proves that the server selects a hybrid group when a client sends a classical key share only.
  If the group is not a hybrid or PQ group, the container prints the reason and exits with a non-zero code.
- A JSON access log. Each line records the negotiated group of that connection.

## Quick start

```
docker compose -f images/nginx/compose.yaml up -d
docker compose -f images/nginx/compose.yaml logs dk-nginx | grep self-test
```

Expected line:

```
dk-nginx: self-test PASS: nginx/1.31.10, OpenSSL 3.5.9, profile compat, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
```

Check it from outside the container, with two different clients:

```
dk-probe tls localhost:8443 --json
openssl s_client -connect localhost:8443 -brief </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Peer Temp Key'
```

`openssl` must be version 3.5 or later. An older client cannot offer a hybrid group, and it gets the classical fallback.

The Compose example makes a self-signed test certificate. For real use, mount your own certificate and key.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `DK_BACKEND` | required | The backend address: `host:port`. |
| `DK_PROFILE` | `compat` | Only `compat` is available in this version. |
| `DK_CERT`, `DK_KEY` | `/certs/tls.crt`, `/certs/tls.key` | Certificate and key paths. The user with uid 101 must be able to read both. |
| `DK_LISTEN` | `8443` | The TLS port. It must be above 1024. |
| `DK_SELFTEST` | `on` | `off` skips the self-test. The container then has no proof, and it says so. |
| `DK_FALLBACK_GROUPS` | `secp384r1` | Replaces the classical fallback list. Groups separated by `:`. An empty value removes the fallback. It cannot remove the hybrid groups. |

The group list comes from `profiles.toml`. The image renders it for OpenSSL as
`X25519MLKEM768:SecP256r1MLKEM768/secp384r1`. The `/` matters: with `:` only, a client that sends a
classical key share gets a classical connection, although both sides support the hybrid group.

## The access log

Stdout carries one JSON object per request. Status messages go to stderr.

```
{"time":"2026-12-03T19:20:11+00:00","service":"3f2a9c1d7b1e","client_addr":"172.18.0.1","tls_version":"TLSv1.3","tls_group":"X25519MLKEM768","tls_cipher":"TLS_AES_256_GCM_SHA384","method":"GET","path":"/","status":200}
```

`tls_group` is the negotiated group in nginx spelling. A value such as `secp384r1` means that the connection had no PQ protection.
The line has no query string and no header value. A TLS handshake with no HTTP request writes no line.

## Limits

Read these before you rely on the image.

1. PQ key exchange protects confidentiality. It does not protect authentication. Your certificate stays classical.
2. The image protects the client-to-proxy hop only. The proxy sends plain HTTP to the backend. Keep that hop on a private network.
3. The `compat` profile permits classical connections for old clients. Those connections have no PQ protection. The startup output says so, and the access log shows each one.
4. Hybrid handshakes are larger. Some old network devices drop them.
5. This image does not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard.
6. A classical certificate can be forged if its signature algorithm fails. PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live.
7. A secret that crossed a classical connection before the change stays exposed. Rotate such secrets.

Limits of this version (M1):

- The self-test proves the local listener only. A load balancer in front of the container can still end TLS with a classical group. Run the probe from outside also.
- The self-test uses one client library (rustls). It makes four handshakes: one that offers hybrid groups first, and one per classical group (`X25519`, `secp256r1`, `secp384r1`) that sends a key share for that group only. It cannot offer `secp521r1` or a finite-field group, so it does not test a key share for those.
- The self-test cannot offer a TLS 1.2 suite with RSA key exchange or a CBC suite. The cipher setting excludes them. The project's tests prove that with OpenSSL for a CBC suite. A suite with RSA key exchange is not tested.
- `linux/arm64` and `linux/amd64` are tested, each on its own CI runner. No multi-arch image exists yet. Only the `compat` profile exists.
- The image has no IPv6 listener.
- Session tickets and session resumption follow the nginx defaults.
- The image has a shell, because the entrypoint is a shell script and the official nginx image is based on Debian.
- The image is not signed. Do not use it in production.
