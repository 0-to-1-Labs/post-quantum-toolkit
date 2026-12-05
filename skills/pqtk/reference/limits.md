# What PQTK does not do

State the limits that apply whenever you report a result. A user who hears only "pass" will believe more than the tool proved.

## The seven known limits

1. PQ key exchange protects confidentiality. It does not protect authentication. Certificates stay classical on the public web: a public CA cannot issue a PQ certificate, and no setting changes that. A classical certificate is the weakest part of a PQ connection.
2. A front proxy protects the client-to-proxy hop only. The proxy-to-backend hop needs its own protection.
3. The default profile is `pq-required`. The `compat` profile is an explicit choice of the user: it permits classical handshakes for old clients. Those connections have no PQ protection: they have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.
4. Hybrid handshakes are larger. Some old network devices drop them.
5. The tools do not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard. That includes the `cnsa` profile.
6. A classical certificate can be forged by an attacker who can attack its signature algorithm; the size of the key does not change that. PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live.
7. A secret that crossed a classical connection before the change stays exposed. The tools protect new connections only. Rotate such secrets.

## Which limits to mention

| The situation | Mention |
|---|---|
| Any "it passes" answer | 1 and 6, and 5 if the user said "compliant" or "CNSA" or "FIPS" |
| The profile is `compat` | 3 |
| A proxy image, or a probe of an edge | 2 |
| The user asks "are we done?" or "are we quantum safe now?" | 1, 6, and 7 |
| A handshake hangs on one network only | 4 |

## Limits per server

These are limits of the upstream software, as tested on nginx 1.31.10 and 1.30.8, HAProxy 3.3.19 and 3.4.9, Apache httpd 2.4.71, Caddy 2.11.9, Traefik 3.8.0, and Envoy 1.39.6. Other versions can differ; the probe result is the proof.

| Server | Hybrid with no setting | Hybrid groups | `cnsa` | Limits TLS 1.3 ciphers | Logs the group |
|---|---|---|---|---|---|
| nginx | Yes | All three | Yes | Yes | Yes |
| HAProxy | Yes | All three | Yes | Yes | Yes |
| Apache httpd | Yes | All three | Yes | Yes | No |
| Traefik | Yes | All three | No | No | No |
| Caddy | Yes | `X25519MLKEM768` only | No | No | No |
| Envoy | **No** | `X25519MLKEM768` only | No | No | Yes |

- **Caddy, Traefik, Envoy:** they accept `TLS_AES_128_GCM_SHA256` in TLS 1.3 and no setting changes that. If the user needs AES-256 only, the answer is nginx, HAProxy, or Apache httpd.
- **Envoy:** it needs an explicit `ecdh_curves` list. With none, a default client gets classical `X25519`.
- **nginx:** `ssl_ecdh_curve` works only in the `http` block or the default `server` of a listen socket.
- **Old distros:** OpenSSL 3.0 to 3.4 has no hybrid group. Debian 12 and Ubuntu 22.04 and 24.04 ship OpenSSL 3.0. The route there is a proxy image in front of the old server.

## Limits of the probe

- It uses one client library. It cannot offer `SecP384r1MLKEM1024`, `secp521r1`, `X448`, or a finite-field group. Each result names them under `not_tested`; `--cross-check` covers them with a local `openssl`.
- It cannot offer a TLS 1.2 suite with RSA key exchange, or a CBC suite.
- Under `cnsa` it proves `MLKEM1024` only.
- It proves the endpoint it connects to. A CDN or load balancer in front of the server is what it sees from outside.
- The SSH result is a prediction for one client. The host key fields say what the server offers, not which key a client uses.
- It does not validate the certificate chain unless asked.

## What the toolkit is not

- Not a cryptographic inventory scanner. Other open source tools do that (pqcscan is one).
- Not a compliance tool.
- Not a fix for email, messaging, DNSSEC, JWT, disk encryption, software signing, or cryptocurrency. The guide in `docs/guide/10-outside.md` gives sources for those.
- Not a source of PQ certificates for public websites. No public CA issues them. The public web has no fix for a forged classical certificate, and the toolkit invents none.

## How to word a limit

- A classical connection has no protection against an attack on classical key exchange. Say "not protected".
- Do not tie a risk to a future event or to a kind of computer. The date of a practical attack is unknown.
- A hybrid group is safe because of its PQ part only.
- RSA 3072 and P-384 are a compatibility choice. They are not a safe state. Do not rank one classical algorithm or key size above another as protection.

## Facts go out of date

PQ support in servers and clients changes each month. A version fact in this skill was true on the test date and can be wrong now.
When the answer depends on such a fact, test it with the probe, or read the support matrix (`pqtk-config matrix`), which carries a date per entry.
