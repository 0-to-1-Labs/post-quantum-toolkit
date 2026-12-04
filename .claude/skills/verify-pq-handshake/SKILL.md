---
name: verify-pq-handshake
description: Prove which key exchange a live TLS or SSH endpoint negotiates. Use this whenever you need to confirm that a server, container image, config fragment, Helm chart, or Ansible role gives post-quantum (hybrid) key exchange, when you write or debug a test that asserts a negotiated group, when a user asks "is this endpoint PQ", or before you mark any TLS or SSH change as done. A config that looks right is not proof; only a handshake is.
---

# Verify a PQ handshake

The rule in this project: a thing is "PQ" only when a real handshake shows the negotiated algorithm.
Read the *negotiated* value. A server's *supported* list proves nothing about what a client gets.

## TLS

Use `pqtk-probe` when it exists (spec 11). Until then, use the commands below.
You need a client built on OpenSSL 3.5 or later. Check with `openssl version`. If the local OpenSSL is older, run the client in a container that has 3.5+.

### Three checks

Run all three. Each answers a different question.

1. **What does a modern client get?**
   ```
   openssl s_client -connect HOST:PORT -servername NAME -groups X25519MLKEM768:secp384r1 -brief </dev/null
   ```
   Find the negotiated group line in the output. Expect `X25519MLKEM768`.

2. **Does the server support PQ at all?**
   ```
   openssl s_client -connect HOST:PORT -servername NAME -groups X25519MLKEM768 -brief </dev/null
   ```
   Expect a completed handshake.

3. **Does the server refuse classical clients?**
   ```
   openssl s_client -connect HOST:PORT -servername NAME -groups secp384r1:X25519:secp256r1 -brief </dev/null
   ```
   Under `pq-required`, expect a handshake failure. Under `compat`, expect success with a classical group.

The output has two formats (tested on OpenSSL 3.5.9 and 4.1.0, 2026-12-02):
- Hybrid and PQ groups: `Negotiated TLS1.3 group: X25519MLKEM768`
- Classical groups: `Peer Temp Key: ECDH, secp384r1, 384 bits`

Match both lines. A grep for only the first line reads a classical handshake as "no result".

Also run a fourth check on OpenSSL-based servers: `-groups secp384r1:X25519MLKEM768`. The client sends a classical key share only.
Expect the hybrid group. A classical result means the server list lacks the `/` tuple separator. See `specs/00-context.md` section 4.2.1.

### Cross-check from the server side

The client view can mislead when a load balancer sits in the path. Also read the server log:

- nginx: add `$ssl_curve` to `log_format`.
- HAProxy: `%[ssl_fc_curve]` (upper-case names). Envoy: `%DOWNSTREAM_TLS_GROUP%` (`P-384` for secp384r1).
- Caddy, Traefik, Apache httpd: no field exists. See `specs/00-context.md` section 4.2.2.

Match your test request by a unique path, then read the group on that log line.

### Certificate class

```
openssl s_client -connect HOST:PORT -servername NAME </dev/null 2>/dev/null | openssl x509 -noout -text | grep -E "Signature Algorithm|Public Key Algorithm"
```

A classical certificate on a public site is expected. Report it as a limit, not a failure.

## SSH

1. **List what the server offers** (no login needed):
   ```
   ssh -vv -o BatchMode=yes -o PreferredAuthentications=none HOST 2>&1 | grep -E "kex: algorithm|peer server KEXINIT|KEX algorithms"
   ```
   The `kex: algorithm:` line shows the negotiated key exchange. Expect `mlkem768x25519-sha256` or `sntrup761x25519-sha512`.

2. **List what the local client supports:** `ssh -Q kex`

3. **Force a hybrid-only client** to prove server support:
   ```
   ssh -o KexAlgorithms=mlkem768x25519-sha256 -o BatchMode=yes -o PreferredAuthentications=none HOST
   ```
   A "no matching key exchange method" error means the server lacks it.

4. **Host key types:** `ssh-keyscan -t rsa,ecdsa,ed25519 HOST`

## Report the result

State, for each endpoint:
- TLS version and negotiated group, with its class (hybrid, PQ, classical).
- Whether a classical-only client succeeds.
- Certificate signature algorithm and class.
- The command you ran and the client version.

If you could not complete a check, say which one and why. Do not report "PQ" from a config file alone.

## Common mistakes

- A client with OpenSSL 3.0 cannot offer a hybrid group. The handshake falls back and the server looks classical.
- A CDN or cloud load balancer ends TLS before the server. You tested the CDN.
- `curl` uses the TLS library it was built with. Check `curl -V` before you trust its result.
- TLS 1.2 has no hybrid groups. A TLS 1.2 handshake is always classical.
