# 00 — Shared context

Last research date: 2026-12-04. Facts in this file can be out of date. Check the "Confidence" column before you rely on a fact.

## 1. Why this project exists

### 1.1 The events of 2026-12-01 and 2026-12-02

- NSA published the advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, version 1.0, seven pages).
  It tells owners, operators, and vendors of National Security Systems (NSS) to accelerate the PQ transition now.
- ONCD, NSA, and CISA released a joint statement. Key lines, read from the CISA copy:
  - "American SI companies have disclosed discoveries that impact the security of some cryptography currently in use."
  - Recent advances "do not present an immediate and widespread threat to that cryptography."
- Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle signed a joint statement.
  It supports the government guidance and asks organizations to move to the NIST PQ algorithms faster.
- No government or company document names a broken algorithm.

### 1.2 What the advisory asks for (P: read in the PDF on 2026-12-03)

Six actions. The advisory orders them "to emphasize quick wins with the broadest reach first" (page 1).

1. **Inventory where cryptography is used** (page 1): TLS, IPsec, SSH, PKI and certificates, code signing, Wi-Fi, identity credentials.
   Record the algorithms. Flag systems with data that needs long-term protection.
2. **Move TLS services to TLS 1.3 with approved crypto profiles** (page 2).
   Enable PQC settings where available; otherwise use the strongest approved classical options (CNSA 1.0).
   Remove weaker elliptic curves and deprecated Diffie-Hellman options. Validate the server configuration and document the change.
   Where TLS 1.3 is not possible, use TLS 1.2 with CNSA 1.0 algorithms.
3. **Stand up PQC certificate authorities and roots of trust** (page 2). The base size for roots is RSA 3K or P-384.
4. **Replace or reconfigure certificates, PKI, and code signing** (page 3).
   Reissue certificates that use deprecated algorithms "with approved algorithms and PQC algorithms as new hardware allows".
   Re-sign software and firmware. Remove old certificate chains and trust anchors.
5. **Update software and firmware to enable PQC** (pages 3 and 4). Then lock each product to the approved profile:
   "Do not leave non-PQC defaults in place."
6. **Triage systems that cannot upgrade, and add live detection** (page 4). Isolate those systems.
   "Deploy live traffic detection tuned to identify weak, legacy cryptography still in use."
   An interim solution is an update to CNSA 1.0 algorithms.

This project maps to actions 2, 3, 5, and 6. Action 1 has existing tools.

The appendix (pages 6 and 7) lists two suites:

| Suite | Key establishment | Signatures | Symmetric | Hash |
|---|---|---|---|---|
| CNSA 2.0 (CNSS Policy 15, March 2025) | ML-KEM-1024 | ML-DSA-87; LMS and XMSS for firmware and software signing | AES-256 | SHA-384 or SHA-512 |
| CNSA 1.0 (CNSS Policy 15, October 2016) | ECDH P-384; DH and RSA with a 3072-bit modulus or more | ECDSA P-384; RSA with a 3072-bit modulus or more | AES-256 | SHA-384 |

Footnote 1 (page 1): CNSA 2.0 is "the suite of post-quantum cryptography (PQC) approved for national security systems (NSS)".
Where the advisory says PQC, the NSS meaning is CNSA 2.0.

### 1.3 Advisory text (P: quoted from the PDF, with page numbers)

- Inventory (page 1): "Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)."
- TLS (page 2): "Enabling PQC settings where available; otherwise configure to the strongest approved classical options. See the Appendix for CNSA 1.0-approved algorithms."
- Hybrid (page 2, a sub-item of the TLS line above): "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications."
- Removal (page 2): "Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences."
- TLS 1.2 (page 2): "Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines."
- Roots (page 2): "Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure." Footnote 3: "2K may be required for legacy support in certain instances."
- Lock (page 4): "After upgrading, configure the product to exclusively use the approved cryptography profile. Do not leave non-PQC defaults in place."

What the text shows, and what it does not:

- The advisory frames the flagged list as "algorithms not approved in CNSA 2.0 or CNSA 1.0". The press quotes left this clause out. It supports the second reading in section 1.4.
- The advisory names no threat, no attack, and no broken algorithm. It does not mention AI. Its only reason is Executive Order 14412 (page 1).
- The advisory permits a hybrid key exchange; it does not recommend one. The first choice is "PQC settings", and for NSS that is ML-KEM-1024.
- The inventory line accepts P-521. The CNSA 1.0 table (page 7) lists P-384 only.
- The TLS 1.3 reference is an Internet-Draft, `draft-becker-cnsa2-tls-profile` (reference 4, page 5). Section 6.1 has its rules.
- The advisory does not mention cipher suites by name, session tickets, or certificate lifetimes.

### 1.4 The open question

Filippo Valsorda infers that 256-bit curves (P-256, X25519, Ed25519) are "likely broken or significantly weaker than we thought."
His reason: AI companies made the disclosure, and the flagged list excludes RSA and P-384.
A second reading: P-256 and Ed25519 were never in the CNSA suites, so the list is routine compliance language.
NSA has confirmed neither reading. The advisory text itself frames the list as "algorithms not approved in CNSA 2.0 or CNSA 1.0" (section 1.3). That fits the second reading; it does not disprove the first.

**Design consequence (changed 2026-12-04; section 1.6 replaces the earlier text):** the question above no longer drives the design.
Under the planning assumption, every classical group has the same standing: none protects a connection, and a larger curve is not safer.
A hybrid group is safe because of its PQ part only, so `X25519MLKEM768` remains a sound default.
The default fallback list stays `secp384r1` for one reason: it is the CNSA 1.0 choice, so it fits the compliance rules that old client fleets follow. That is a compatibility reason, not a security reason.
The fallback list stays a setting.

### 1.5 Public claims after the advisory (2026-12-03, not verified)

Public posts by technology executives now say that all classical public-key cryptography is at near-term risk, including RSA 2048 and P-384.
One such post is the source for the scope changes of 2026-12-03 (cipher policy, certificate strength, exposure report, VPN keys, credential rotation).
The posts give no evidence, and some call themselves speculative. No primary source confirms them. **Do not cite them as fact in a tool or a guide.**

Design consequences, valid whether the claims hold or not:

- The claims list P-384 as at risk, and also repeat the NSA interim choice of RSA 3072 and P-384. Keep P-384 as the default fallback, keep the fallback a setting, and treat `pq-required` as the destination. (2026-12-04: section 1.6 goes further. `pq-required` is the default.)
- If classical signatures fail, an attacker can forge a certificate and intercept a live connection. PQ key exchange does not stop that. The "forged authentication" row below is then a near-term threat, not a later one.
- Symmetric strength matters: prefer AES-256 and ChaCha20, and SHA-384 or better. See section 6.

### 1.6 The planning assumption (user decision, 2026-12-04)

The project designs for this assumption as true. It is a decision of the user, not a fact, and no primary source states it. The project spends no effort on whether it is true.

**The assumption:** P=BQP is proven, by a proof that gives a galactic algorithm. A public announcement is expected.

What it means for this project:

- **Classical public-key cryptography has a classical polynomial-time attack.** This covers RSA, finite-field Diffie-Hellman, and every elliptic curve algorithm. The attacker needs no quantum computer.
- **The attack is galactic.** It exists, but its cost today can be beyond any real computer. The date of a practical attack is unknown. Plan as if it comes.
- **Key size no longer buys safety.** A polynomial attack scales with the key. RSA 3072 and P-384 have no special standing over smaller classical keys, except against the attacks that are practical today.
- **AES and hash functions are not affected.** The cipher policy stays: AES-256 or ChaCha20, and SHA-384 or better.
- **ML-KEM, ML-DSA, and SLH-DSA are not broken by the result.** Lattice problems are not known to be in BQP. ML-KEM and ML-DSA rest on one assumption family, so the project needs a second line of defense where upstream offers one (section 4.8). SLH-DSA rests on hash functions only.
- **A hybrid group is still safe, but only because of its PQ part.** The classical part is no longer a hedge.

**The wording rule.** The assumption drives the design. It is not a citation. Until a primary source exists, a tool, a README, or a guide must not say "P=BQP is proven", and must not name the assumption as a fact.
User-facing text must be correct without the claim. Example: "classical fallback is ON: these connections have no protection against an attack on classical key exchange."
A spec and a plan can name the assumption, with this section as the reference.

Design consequences:

- The default profile of every tool is `pq-required`. `compat` is an explicit choice of the user (section 6).
- Authentication is a near-term problem, at the level of key exchange (section 2). The private PKI work moves up (`specs/README.md`).
- No class name and no text suggests that a classical key, certificate, or signature is safe because it is large. This covers the certificate strength classes (spec 11), SSH keys (spec 07), and the release signature (spec 01).
- The threat is not tied to a quantum computer. No text says "until a quantum computer exists".

## 2. Threat model

The attacker is classical: an attacker with ordinary computers and the attack of section 1.6. The date of a practical attack is unknown, so each threat below counts as near-term.
RSA 3072 and P-384 are not a fix for a row of this table. They are a compatibility choice for systems that cannot use a PQ algorithm yet.

| Threat | What it means | Fix | Difficulty |
|---|---|---|---|
| Harvest now, decrypt later | An attacker records traffic today and decrypts it when the attack on classical key exchange is practical. | PQ or hybrid key exchange | Low: a server setting |
| Forged authentication | An attacker computes a classical signature key and impersonates a server, a user, or a software vendor in a live connection. A near-term threat, at the same level as the row above. | PQ signatures (ML-DSA, SLH-DSA) in certificates and keys. The public web has no fix today (section 4.6). | High: needs CA and client support |
| Exposed secrets | A credential crossed a classical TLS or SSH connection in the past. A recorded session can reveal it later. | Find the exposed services, then rotate the credentials | Medium: needs an inventory |
| Weak symmetric cipher | A connection uses AES-128 or a hash below SHA-384. | Cipher policy in each profile | Low on OpenSSL-based servers; not possible in TLS 1.3 on Caddy and Envoy |
| Downgrade | An attacker or an old client forces a classical handshake. | Refuse classical groups (`pq-required` profile) | Medium: breaks old clients |
| False assurance | A team believes it has PQ protection and does not. | Proof by handshake test, per-connection logging | Low: this project's main value |

## 3. Algorithms and standards

| Item | Purpose | Standard | Notes |
|---|---|---|---|
| ML-KEM-768, ML-KEM-1024 | Key establishment | FIPS 203 | CNSA 2.0 requires ML-KEM-1024. |
| ML-DSA-44, -65, -87 | Signatures | FIPS 204 | CNSA 2.0 requires ML-DSA-87. |
| SLH-DSA | Signatures (hash-based) | FIPS 205 | Large signatures. A conservative backup. |
| LMS, XMSS | Firmware signing | NIST SP 800-208 | Stateful. Out of scope here. |
| `X25519MLKEM768` | TLS 1.3 hybrid group | RFC 10024 (August 2026) | IANA codepoint 0x11EC. The web default. |
| `SecP256r1MLKEM768` | TLS 1.3 hybrid group | RFC 10024 | For FIPS environments that require a NIST curve. |
| `SecP384r1MLKEM1024` | TLS 1.3 hybrid group | RFC 10024 | The nearest hybrid to CNSA 2.0. |
| ML-DSA in X.509 | Certificates | RFC 9881 (October 2025) | Pure ML-DSA only. |
| `mlkem768x25519-sha256` | SSH hybrid key exchange | OpenSSH 9.9+ | Default in OpenSSH 10.0 per secondary sources. |

Key share sizes for `X25519MLKEM768`: client 1,216 bytes, server 1,120 bytes (secondary source).
The larger ClientHello can exceed one packet. Some old middleboxes drop it.

## 4. Software support

Confidence: **T** = tested on 2026-12-02 with a real handshake; section 12 has the record. **P** = read in a primary source. **S** = secondary source only. **U** = not confirmed.

### 4.1 TLS libraries

| Library | Hybrid key exchange | ML-DSA | Confidence |
|---|---|---|---|
| OpenSSL 3.5.9, 4.1.0 | `X25519MLKEM768` in default groups. Also `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and pure `MLKEM512/768/1024` as TLS groups. | ML-DSA-44/65/87 in default and FIPS providers | T for groups, P for ML-DSA (OpenSSL docs) |
| OpenSSL 3.0–3.4 | None without the OQS provider | None | S |
| Go `crypto/tls` 1.24+ | On by default | Blocked on `crypto/mldsa` | S |
| rustls 0.23.47 + aws-lc-rs 1.19.0 | `X25519MLKEM768` first by default (`prefer-post-quantum` is a default feature). Also `SECP256R1MLKEM768`, `MLKEM768`, `MLKEM1024`. **No `SecP384r1MLKEM1024`, no `secp521r1`.** | ML-DSA-44/65/87 verification on by default since 0.23.44 | T |
| BoringSSL | Available | U | S |
| Python `ssl` | Depends on the linked OpenSSL. Group-selection API is not confirmed. | U | U |

### 4.2 Proxies

| Proxy (official image, tested version) | TLS library | Default with no setting | Setting | Hybrid groups it accepts | Confidence |
|---|---|---|---|---|---|
| nginx 1.31.10 (mainline), 1.30.8 (stable) | OpenSSL 3.5.9 | `X25519MLKEM768` | `ssl_ecdh_curve` | All three, and pure `MLKEM1024` | T |
| HAProxy 3.3.19, 3.4.9 (LTS) | OpenSSL 3.5.9 | `X25519MLKEM768` | `curves` on `bind`, or `ssl-default-bind-curves` | All three, and pure `MLKEM1024` | T |
| Apache httpd 2.4.71 | OpenSSL 3.5.9 | `X25519MLKEM768` | `SSLOpenSSLConfCmd Groups` | All three (pure `MLKEM1024` not tested) | T |
| Caddy 2.11.9 | Go 1.27.3 | `X25519MLKEM768` | `curves` in a `tls` block | `x25519mlkem768` only. Caddy rejects the other two names. | T |
| Traefik 3.8.0 | Go 1.27.4 | `X25519MLKEM768` | `curvePreferences` in TLS options | All three | T |
| Envoy 1.39.6 | BoringSSL | **Classical `X25519`. No hybrid group.** | `ecdh_curves` in `tls_params` | `X25519MLKEM768` only. Envoy rejects the other two names. It negotiates pure `MLKEM1024` also (T, 2026-12-04). | T |
| Istio 1.27.8+ | Envoy | — | `meshConfig.tlsDefaults.ecdhCurves`. Applies to gateways, not to mesh-internal mTLS. | — | S (Red Hat docs) |

Facts from the tests on 2026-12-02:

- **The HAProxy vendor claim is false for the official image.** The Docker Official Image builds HAProxy from source against Debian 13 OpenSSL 3.5.9. It negotiates hybrid groups.
- **The official nginx, HAProxy, and httpd images already link OpenSSL 3.5.** No source rebuild is necessary for PQ key exchange.
- **Envoy needs an explicit `ecdh_curves` list.** With no list, a hybrid-only client fails and a default client gets `X25519`.
- **Earlier versions are not tested.** The minimum version of each proxy that supports a hybrid group is not verified.

### 4.2.1 Server preference and the OpenSSL tuple syntax (T)

A list with `:` separators does not make an OpenSSL 3.5 server prefer the hybrid group.
Test: nginx with `ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:secp384r1`. A client offers `secp384r1:X25519MLKEM768` and sends a key share for `secp384r1` only.
Result: the server negotiates `secp384r1`. The connection is classical although both sides support the hybrid group.

OpenSSL 3.5 has a tuple separator, `/`. The server uses the first tuple that has a common group, and sends a HelloRetryRequest when necessary.
Test: `ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768/secp384r1` with the same client. Result: `X25519MLKEM768`.
The same result holds for HAProxy `curves` and Apache `SSLOpenSSLConfCmd Groups`.
Caddy, Traefik, and Envoy prefer the server's first common group with a plain ordered list.

### 4.2.2 The negotiated group in access logs

| Proxy | Log field | Value for the hybrid group | Value for P-384 | Confidence |
|---|---|---|---|---|
| nginx | `$ssl_curve` | `X25519MLKEM768` | `secp384r1` | T |
| HAProxy | `%[ssl_fc_curve]` | `X25519MLKEM768` (always upper case: `SECP256R1MLKEM768`) | `SECP384R1` | T |
| Envoy | `%DOWNSTREAM_TLS_GROUP%` | `X25519MLKEM768` | `P-384` | T |
| Caddy 2.11.9 | None. No log field and no placeholder. | — | — | T, and P (source at tag `v2.11.9`) |
| Traefik 3.8.0 | None. The access log has `TLSVersion` and `TLSCipher` only. | — | — | P (source at tag `v3.8.0`) |
| Apache httpd 2.4.71 | None found. `%{SSL_CURVE}x` and `%{SSL_SERVER_TEMP_KEY}x` print `-`. | — | — | T |

All three proxies that log the group print a name, not a hex codepoint. The spelling differs per proxy. Every tool must map aliases to one canonical name.
nginx logs `prime256v1` for `secp256r1` (T, 2026-12-03, nginx 1.31.10 with OpenSSL 3.5.9). It logs `X25519`, `secp384r1`, `secp521r1`, `SecP256r1MLKEM768`, and `X25519MLKEM768` by their canonical names (T).
The alias table is in `profiles.toml`, in the `[groups]` table. The match ignores case.
A resumed TLS 1.3 session logs the group in all three (T).
TLS 1.2 handshakes also log the group (`secp384r1` in nginx, `SECP384R1` in HAProxy, `P-384` in Envoy).

### 4.2.3 `openssl s_client` output (T: OpenSSL 3.5.9 and 4.1.0)

The output has two formats. The format depends on the group type, not on the OpenSSL version.

- Hybrid and pure PQ groups: `Negotiated TLS1.3 group: X25519MLKEM768`
- Classical groups, TLS 1.3 and TLS 1.2: `Peer Temp Key: ECDH, secp384r1, 384 bits` or `Peer Temp Key: X25519, 253 bits`

A check that greps only for `Negotiated TLS1.3 group` reads a classical handshake as "no result".

### 4.2.4 Cipher suite control (T, 2026-12-03)

Test: each proxy with a cipher setting that permits AES-256-GCM and ChaCha20-Poly1305 only. Client: OpenSSL 3.5.9.

| Proxy | TLS 1.3 setting | AES-128-only TLS 1.3 client | TLS 1.2 AES-128 client | Default choice for a default OpenSSL client |
|---|---|---|---|---|
| nginx 1.31.10 | `ssl_conf_command Ciphersuites …` | Refused, alert 40 | Refused (`ssl_ciphers`) | `TLS_AES_256_GCM_SHA384` |
| HAProxy 3.4.9 | `ciphersuites …` on `bind` | Refused, alert 40 | Refused (`ciphers`) | `TLS_AES_256_GCM_SHA384` |
| Caddy 2.11.9 | **None. The `ciphers` option does not affect TLS 1.3.** | **Accepted** | Refused (`ciphers`) | **`TLS_AES_128_GCM_SHA256`** |
| Envoy 1.39.6 | **None. `cipher_suites` does not affect TLS 1.3.** | **Accepted** | Refused (`cipher_suites`) | `TLS_AES_256_GCM_SHA384` |

With no setting, all four accept AES-128 in TLS 1.3 and TLS 1.2. nginx with no setting follows the client's order.
Go `crypto/tls` and BoringSSL fix the TLS 1.3 suite list by design. Traefik (Go) behaves like Caddy, and Apache httpd behaves like nginx (T, 2026-12-04; section 4.2.5).

### 4.2.5 Facts from the image tests (T, 2026-12-04)

Each fact has a test in `tests/e2e/`. Versions: nginx 1.31.10 and 1.30.8, HAProxy 3.3.19 and 3.4.9, Caddy 2.11.9, Envoy 1.39.6, on linux/arm64.

| Proxy | Fact |
|---|---|
| nginx | The `stream` module has `$ssl_curve`, and it takes `ssl_ecdh_curve` with the `/` separator and `ssl_conf_command Ciphersuites`. |
| nginx | `proxy_ssl_conf_command Groups <list>` sets the groups that nginx offers to a TLS backend, in `http` and in `stream`. |
| nginx | The `stub_status` variables (`$connections_active` and three more) work in a `return` directive with no `stub_status` location. The official image has no Prometheus module. |
| HAProxy | `ssl-default-bind-curves` takes the `/` separator. `crt-store` with `load crt … key …` reads the key from a second file. |
| HAProxy | A `log-profile` with `on error drop` keeps handshake errors out of one log target. A second profile with `on any drop` and `on error format …` sends only those errors to another target. `on close drop` did not remove the normal access line. |
| HAProxy | A `server` line takes `ssl-min-ver TLSv1.3` and `curves <list>` for the backend hop. In master-worker mode, `SIGUSR2` reloads and `SIGUSR1` stops gracefully. |
| Caddy | `log_append <field> {placeholder}` with a placeholder that Caddy does not know writes JSON `null`. The image uses this for `tls_group`. |
| Caddy | The `filter` log encoder can delete the `request` and `resp_headers` objects. `{http.request.tls.version}` prints `tls1.3`; `{http.request.tls.cipher_suite}` prints the IANA name. |
| Caddy | `tls_curves` in the `http` transport of `reverse_proxy` sets the groups that Caddy offers to a TLS backend. |
| Envoy | `%DOWNSTREAM_TLS_GROUP%`, `%DOWNSTREAM_TLS_VERSION%`, and `%PATH(NQ)%` (the path with no query string) work in a JSON access log. |
| Envoy | `ecdh_curves` in an `UpstreamTlsContext` sets the groups that Envoy offers to a TLS backend. |
| Envoy | With an explicit list `[MLKEM1024, X25519MLKEM768]`, a client that offers both gets `MLKEM1024`. A default OpenSSL 3.5 client gets `X25519MLKEM768`. |
| All four | With the image config, a client with OpenSSL 1.1.1n cannot complete a TLS 1.0 or TLS 1.1 handshake. The same client completes both against an OpenSSL 1.1.1 server (the control case). The proxy defaults with no config are not tested. |
| All four | Each image runs as uid 101 with `--cap-drop ALL`, `--security-opt no-new-privileges`, and a read-only root file system (with a `tmpfs` at `/tmp`). |
| lego 5.8.2 | `lego run` gets or renews a certificate. `--deploy-hook` runs after a new certificate, with `LEGO_HOOK_CERT_PATH` and `LEGO_HOOK_CERT_KEY_PATH`. `--key-type EC384` gives a P-384 key. Tested against Pebble 2.10.3. |

Facts from the generator tests (T, 2026-12-04; `tests/e2e/test_config_real.py`):

- **nginx 1.31.10 and 1.30.8:** on a shared listen socket, the `ssl_ecdh_curve` of the default `server` applies to every name. The directive in another `server` block has no effect, and nginx prints no warning (UG-10). The directive works in the `http` block.
- **Apache httpd 2.4.71:** `SSLCipherSuite TLSv1.3 <list>` sets the TLS 1.3 suites and `SSLCipherSuite <list>` sets the TLS 1.2 suites; with both, an AES-128-only client is refused. `SSLOpenSSLConfCmd Groups` takes the `/` separator and pure `MLKEM1024`. All of these work in the server config, outside a virtual host.
- **Traefik 3.8.0:** `cipherSuites` in a TLS option covers TLS 1.2 only; an AES-128-only TLS 1.3 client completes a handshake. It accepts the three hybrid groups, `X25519`, `CurveP256`, `CurveP384`, and `CurveP521`, and it rejects `MLKEM1024`.
- **Traefik 3.8.0:** a named TLS option applies only to a client that sends a server name from a `Host` rule of a router. Every other client gets `tls.options.default`. A router with no host rule and a named option makes Traefik log an error and use the default.

One fact about shells, because it caused a bug: BusyBox `ash` (the Caddy image) does not read `\]` inside a bracket expression of a `case` pattern as dash does. A portable pattern puts `]` first: `[!][A-Za-z0-9-]`.

### 4.3 Operating systems

| Distro | OpenSSL | Result |
|---|---|---|
| Debian 13 | 3.5.9 (T) | System nginx gets hybrid groups. |
| Debian 12 | 3.0 | No hybrid groups. |
| Ubuntu 22.04, 24.04 | 3.0 | No hybrid groups. |
| RHEL 9, RHEL 10, Ubuntu 26.04, Alpine | — | U. Verify before use. |

OpenSSL 3.0 upstream support ended in September 2026 (secondary source).
This table is the reason spec 03 exists. Most production hosts run a distro with OpenSSL 3.0.

### 4.4 Clients

- Chrome, Firefox, Edge, and Safari negotiate `X25519MLKEM768` (S).
- Chrome 150 is reported to accept ML-DSA trust anchors for private PKI (S).
- Non-browser clients (Java, Python, .NET, old curl, IoT) are the unknown. Spec 05 measures them.

### 4.5 SSH

- OpenSSH 9.9 added `mlkem768x25519-sha256` (P: OpenSSH release notes). It is the default from 10.0 (S).
- `sntrup761x25519-sha512` has been the default hybrid since 9.0.
- Tested on 2026-12-03 with `ssh -vv` and `ssh -G` (T). Images: `linuxserver/openssh-server`, pinned in `images/_shared/versions.env`.

| Server | Server key exchange list starts with | An OpenSSH 10.3 client negotiates |
|---|---|---|
| OpenSSH 8.8 | `curve25519-sha256` (no hybrid algorithm in the list) | `curve25519-sha256` |
| OpenSSH 9.9 | `sntrup761x25519-sha512`, then `sntrup761x25519-sha512@openssh.com`, then `mlkem768x25519-sha256` | `mlkem768x25519-sha256` |
| OpenSSH 10.3 | `mlkem768x25519-sha256`, then the two `sntrup761` names | `mlkem768x25519-sha256` |

- The client's order decides, not the server's (RFC 4253 section 7.1). The OpenSSH 9.9 row shows it.
- The default client list of OpenSSH 10.3 (T, `ssh -G`): `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`, `curve25519-sha256@libssh.org`, the three `ecdh-sha2-nistp` algorithms, `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group14-sha256`.
- The OpenSSH 10.3 server list has no finite-field Diffie-Hellman algorithm (T). The 8.8 and 9.9 lists have four.
- The 9.9 and 10.3 server lists end with `ext-info-s` and `kex-strict-s-v00@openssh.com`. These are protocol flags, not key exchange algorithms.
- **PQ signature keys (P, the official release notes, read 2026-12-04).** OpenSSH 10.4 (2026-07-06) added an experimental composite signature scheme of ML-DSA-44 and Ed25519, off by default. OpenSSH 10.6 (2026-10-06) enabled it as `ssh-mldsa44-ed25519` ("enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm"); a key from the 10.4 form must be made again. Portable 10.6p2 (2026-11-05), the newest release, allows it as a CA signature algorithm.
  Names: key algorithm `ssh-mldsa44-ed25519`, certificate `ssh-mldsa44-ed25519-cert`, `ssh-keygen -t mldsa44-ed25519`. `ssh-keygen -A` of 10.6p2 makes a host key of this type also.
  The type is in the default `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, and `CASignatureAlgorithms` of 10.6p2, but last in each list: a classical type has preference (P: `ssh_config.5` at tag `V_10_6_P2`).
  OpenSSH has no pure ML-DSA and no SLH-DSA key type. The IETF draft is `draft-ietf-sshm-composite-sigs-01` (2026-11-17, a working group document); it names `ssh-mldsa87-p384` also, which no OpenSSH release note shows (U).
  Not tested by this project: a handshake with this host key type; a Git or GitHub signature with it.
- OpenSSH warns about a key exchange that is not PQ: the client since 10.1 and the server since 10.6, with the option `WarnWeakCrypto`, on by default (P: release notes).
- OpenSSH 10.5 reportedly added `mlkem768nistp256-sha256` (S). AlmaLinux 10 has it, and `mlkem1024nistp384-sha384`, in its OpenSSH 9.9p1 package (T, 2026-12-05).
- **Distribution packages (T, 2026-12-05, `ssh -V`, `ssh -Q kex`, and `sshd -T` in a container of each image):**

| Distribution | OpenSSH | Hybrid algorithms in the default server list |
|---|---|---|
| Amazon Linux 2 | 7.4p1 | None. The binary has none, and no drop-in directory exists. |
| Ubuntu 22.04 | 8.9p1 | `sntrup761x25519-sha512@openssh.com`, after five classical algorithms. |
| Debian 12 | 9.2p1 | The two `sntrup761` names, first. |
| Ubuntu 24.04 | 9.6p1 | `sntrup761x25519-sha512@openssh.com`, first. |
| Rocky Linux 9, Amazon Linux 2023 | 9.9p1 | **None.** The binary has three; the system crypto policy `DEFAULT` removes them, on the server and on the client. |
| AlmaLinux 10 | 9.9p1 | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, first, by the crypto policy. No `sntrup761`. |
| Debian 13 | 10.0p2 | `mlkem768x25519-sha256`, then the two `sntrup761` names. |

  No row has the key type `ssh-mldsa44-ed25519`. Fedora 45 (OpenSSH 10.6p1) and Debian forky (10.6p2) have it; Ubuntu 26.10 (10.5p1) has the experimental name `ssh-mldsa44-ed25519@openssh.com` only (T, 2026-12-06).
  A default 10.6 client uses `ssh-ed25519` against a server with both keys; with the PQ type first in `HostKeyAlgorithms` it uses the PQ key. `UpdateHostKeys` teaches a client each new host key after one login (T, 2026-12-06, `tests/e2e/test_ssh_hostkeys.py`).
  A default client of Rocky Linux 9 or Amazon Linux 2023 gets "no matching key exchange method found" from a server with a hybrid-only list (T, `ssh -vv`).
  `sntrup761x25519-sha512@openssh.com` is from OpenSSH 8.5, off by default, and the default from 9.0; `Include` in `sshd_config` is from 8.2 (P: the release notes).

### 4.6 Certificates and PKI

- Public CAs cannot issue ML-DSA certificates for websites. The CA/Browser Forum has no ballot that allows it (S).
- Let's Encrypt plans Merkle Tree Certificates: staging in late 2026, production in 2027 (S). These are targets.
- Private PKI can use ML-DSA today: AWS Private CA (since 2025-11-10), Microsoft AD CS, Infisical, OpenSSL 3.5 (S/P).
- step-ca: ML-DSA is merged and not released; the newest release 0.30.2 has none (P: smallstep/certificates issue 2717, a maintainer comment of 2026-12-04). cert-manager: a design for ML-DSA private keys is in 1.22.0-alpha.0 behind a feature gate; SLH-DSA is a non-goal (P: the design document of 2026-10-07).
- HashiCorp Vault PKI and AWS Private CA have ML-DSA and no SLH-DSA (P: the API references). EJBCA has SLH-DSA CA keys from 9.3 (P: Keyfactor docs).
- **Under section 1.6 the public web has no fix for authentication.** A public site must use a classical certificate. The project states this limit and invents no mitigation.

**ML-DSA and SLH-DSA in certificates: who can verify (read 2026-12-04).**

| Software | ML-DSA certificate signature | SLH-DSA certificate signature | Level |
|---|---|---|---|
| X.509 standard | RFC 9881 | RFC 9909 (December 2025) | P |
| OpenSSL 3.5 and later | Yes (T for an ML-DSA-65 leaf) | Keys and signatures since 3.5.0, in the default and the FIPS provider. `openssl req -x509` makes an SLH-DSA certificate (upstream test). Chain verification in a TLS handshake with an SLH-DSA-signed CA certificate: works (T, 2026-12-04, OpenSSL 3.5.9; see the test note below). TLS handshake signatures with SLH-DSA: only on the 4.1 branch. | P; T for the chain |
| Go | Yes from Go 1.27 (`crypto/mldsa`, `crypto/x509`, TLS 1.3). Not in 1.26. | No package and no accepted proposal found. | P |
| rustls 0.23.44 and later with aws-lc-rs | Yes, on by default | No (T: the probe refuses the chain with `UnsupportedSignatureAlgorithm`) | P; T for both with 0.23.47 |
| BoringSSL (main) | Yes | Key types exist; the X.509 code does not verify SLH-DSA | P (source) |
| AWS-LC 5.15.0 | Yes | No | P (source) |
| Bouncy Castle Java | Yes from 1.79 | Yes from 1.79; TLS 1.3 schemes in BCJSSE from 1.83 | P |

SLH-DSA sizes (FIPS 205, table 2): the public key has 32, 48, or 64 bytes. A signature has 7,856 bytes (128s), 16,224 bytes (192s), or 29,792 bytes (256s); the `f` sets are about twice as large.
**Test note (T, 2026-12-04, OpenSSL 3.5.9 in the pinned nginx image; a manual test, not in the suite yet).** Three chains from `openssl req` and `openssl x509`: a root, an ML-DSA-65 issuing CA, and a leaf.
- Root `SLH-DSA-SHA2-256s`, leaf ML-DSA-65: `openssl verify` passes. `openssl s_client -verify_return_error` with that root completes a TLS 1.3 handshake with `openssl s_server` ("Verification: OK", group `X25519MLKEM768`). With another root it fails.
- Root `SLH-DSA-SHA2-128s`, leaf ECDSA P-384: the same result.
- Root ML-DSA-87, leaf ML-DSA-65: the same result, and `pqtk-probe tls --verify-cert` (rustls 0.23.47) passes also. Against the SLH-DSA chain the probe fails: rustls has no SLH-DSA verification.
- The issuing CA certificate has 32,010 bytes with an `SLH-DSA-SHA2-256s` signature, 10,078 bytes with `128s`, and 6,849 bytes with ML-DSA-87. A server sends this certificate in each full handshake.

**Servers with a PQ chain (T, 2026-12-05 UTC; `tests/e2e/test_pki_images.py`, linux/arm64).** Each of the four images serves the `mldsa` chain and the `slhdsa-root` chain (spec 08, Part 1) under each profile that it has. The self-test passes, an `openssl s_client` that trusts the root only completes the handshake, and another root fails. Versions: nginx 1.31.10 and HAProxy 3.3.19 with OpenSSL 3.5.9, Caddy 2.11.9 with Go 1.27.3, Envoy 1.39.6 with BoringSSL.
**The form of the ML-DSA private key file (T).** OpenSSL 3.5.9 writes the seed and the expanded key by default. nginx reads that form and the seed-only form. Caddy refuses the default form ("ML-DSA private keys with both seed and expanded key …") and the expanded-only form, and Envoy refuses both also (`PRIVATE_KEY_WAS_NOT_SEED`). Both read the seed-only form: `openssl pkey -in key.pem -provparam ml-dsa.output_formats=seed-only -out key-seed.pem`.
A server does not verify its own chain, so a Go or BoringSSL server can send a chain under an SLH-DSA root. A Go or BoringSSL client cannot verify it.

**Clients with a PQ chain (T, 2026-12-05 UTC; `tests/e2e/test_pki_clients.py` and `test_pki_hop.py`; server `pqtk-nginx` with OpenSSL 3.5.9; default client settings).** The data is `pki-matrix.toml`.

| Client | ML-DSA chain | Chain under an SLH-DSA root |
|---|---|---|
| curl 8.14.1, Python 3.14.10, and Node.js 24.23.0, each with OpenSSL 3.5.9 | pass | pass |
| nginx 1.31.10 and HAProxy 3.3.19 as a client (the backend hop) | pass | pass |
| Caddy 2.11.9 (Go 1.27.3) as a client | pass | fail |
| Envoy 1.39.6 as a client, with the signature algorithm list of IMG-R39 | pass | fail |
| Envoy 1.39.6 as a client, default settings | fail: it offers no ML-DSA signature algorithm | fail |
| `pqtk-probe` (rustls 0.23.47) | pass | fail (UG-13) |
| Go 1.27.4 `net/http`, against an OpenSSL server | fail (UG-14) | fail |
| Go 1.27.4 `net/http`, against `pqtk-caddy` and `pqtk-envoy` | pass | not tested |
| Java 25.0.5 `HttpClient`, JDK provider | fail | fail |
| Java 25.0.5 with Bouncy Castle JSSE 1.87, default settings | fail: it offers no ML-DSA signature algorithm | fail |
| Java 25.0.5 with Bouncy Castle JSSE 1.87 and `jdk.tls.client.SignatureSchemes` with the ML-DSA schemes | pass | fail: the certificate message has 37,624 bytes, over the Bouncy Castle limit of 32,768 |

- A Python client (3.13 and later) refuses a CA certificate with no key usage extension. The reference CA must set `keyUsage` on each CA certificate.
- **Go 1.27.4 and OpenSSL servers (cause: P, the Go source at tag `go1.27.4`; T for the effect).** Go 1.27.4 leaves ML-DSA out of the `signature_algorithms_cert` extension on purpose, as a workaround for network devices that reject it (go.dev/issue/82536, merged to the 1.27 branch on 2026-10-29). Its `signature_algorithms` list keeps ML-DSA. An OpenSSL 3.5.9 server (nginx, HAProxy, `s_server`) then finds no chain that it can send and answers "no suitable signature algorithm". A Go server (Caddy) and a BoringSSL server (Envoy) send the ML-DSA chain to the same client, and the handshake completes.
- **Two certificates on one listener (T, 2026-12-05; P for the HAProxy cause, `src/ssl_clienthello.c` at tag `v3.3.19`).** nginx 1.31.10, HAProxy 3.3.19, and Envoy 1.39.6 serve an ECDSA and an ML-DSA certificate on one listener, and select by the client's signature algorithms. A client that offers both kinds gets the ML-DSA chain from nginx, and the ECDSA chain from HAProxy and Envoy. HAProxy takes certificates in a fixed order: ECDSA, RSA, then any other kind (UG-17). HAProxy selects in its server name lookup: with two `crt` entries, a client with no server name gets the first entry only; two `default-crt` entries give that client the selection also. Caddy 2.11.9 with two `tls` directives in one site block selects in the same way, and gives the first certificate to a client that offers both. Envoy refuses a client with ML-DSA only when the ECDSA certificate is first in its list (UG-18). Log values for the certificate of a connection: nginx has `$ssl_sigalg` (empty for a resumed session), HAProxy has `ssl_f_serial`, `ssl_f_sig_alg`, and `ssl_f_key_alg`; Envoy and Caddy have none.
- **OpenSSL as a CA (T, 2026-12-05, OpenSSL 3.5.9).** `openssl ca` signs a certificate and a CRL with an ML-DSA-87 key and with an `SLH-DSA-SHA2-128s` key. `openssl genpkey -aes-256-cbc` writes both key types with a passphrase, and OpenSSL reads them again. The reference CA script `pki/pqtk-ca.sh` uses these commands only.
- **The cross-signed issuing CA with an `SLH-DSA-SHA2-128s` root (T, 2026-12-05).** nginx, HAProxy, Caddy, and Envoy serve the three certificates. With both roots trusted: curl, Python, and Node.js (OpenSSL 3.5.9) and rustls pass. A Bouncy Castle 1.87 client passes with the ML-DSA root only; with both roots it passed with 1 of 6 new CAs (cause not checked; spec 08, open question 13).
  Go 1.27.3 sends ML-DSA in that extension. That is why Caddy 2.11.9, built with Go 1.27.3, passes as a client; a Caddy built with Go 1.27.4 will not. The Go issue says that Go 1.28 will drop the extension.
- **Java.** The system property `jdk.tls.client.SignatureSchemes` with the ML-DSA schemes makes the Bouncy Castle client pass against all four images. The same property has no effect with the JDK provider of JDK 25.0.5 (T, a manual test).
- Not tested: a Java client with the signature schemes set by hand; a browser.

**Consequence:** an SLH-DSA root rests on hash functions only, but a client must verify the root's signature on the next certificate. Go, rustls, BoringSSL, and AWS-LC clients cannot do that today. Caddy and Traefik (Go) and Envoy (BoringSSL) are in that group.

### 4.7 FIPS modules (2026-12-04)

| Fact | Level | Source |
|---|---|---|
| The OpenSSL FIPS Provider has FIPS 140-3 certificate 5586: Active, level 1, first validated 2026-11-13, sunset 2031-11-12. Its algorithm list has ML-KEM, ML-DSA, and SLH-DSA. | P | NIST CMVP certificate page 5586 |
| The module version of certificate 5586 is 3.5.9. The module is the file `fips.so`. | P | Security policy, table 2; the OpenSSL source page |
| The security policy names three hybrid schemes for TLS 1.3: `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and `X25519MLKEM768`. X25519 is allowed inside `X25519MLKEM768` only. Standalone X25519, X448, and `X448MLKEM1024` are not allowed (`fips=no`). | P | Security policy, section 2.7 and tables 8 and 9 |
| The tested environments on Linux are Ubuntu 22.04.1, Ubuntu 24.04.2, Debian 11.5, and Debian 12, each on an Intel or AMD processor. No Linux environment on ARM, no Debian 13, and no container is in the list. The policy lists no vendor-affirmed environment. | P | Security policy, table 3 |
| The policy gives the build: the source archive `openssl-3.5.9.tar.gz`, `./Configure enable-fips`, `make`, `make install_fips`, then `openssl fipsinstall`. An operator runs the steps on each platform. | P | Security policy, section 11.1 |
| Another OpenSSL release can use the validated provider. It must not build and use its own FIPS provider. | P | The OpenSSL source page |
| The official `nginx` and `haproxy` images (Debian 13, OpenSSL 3.5.9) hold no `fips.so`. | T | `ls` of the modules directory in each pinned image |
| A `fips.so` built from the verified 3.5.9 archive loads in the official nginx image. `openssl fipsinstall -pedantic` passes. With `default_properties = fips=yes`, nginx negotiates `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. It refuses a client that offers X25519 only, in TLS 1.3 and TLS 1.2 (alert 40). | T (linux/arm64, one run) | A test build, not kept |
| In FIPS mode nginx refuses to load a group list that names `X25519`: `SSL_CTX_set1_curves_list` fails. | T | The same test |
| AWS-LC has certificate 5298 ("AWS-LC 3 Cryptographic Module (dynamic)"): Active, first validated 2026-06-03. Its list has ML-KEM and no ML-DSA. | P | NIST CMVP certificate page 5298 |

A module that runs outside its tested environments is not a validated configuration. The test build above runs on Debian 13 in a container, so it is outside table 3.
Not verified: the module version of certificate 5298; the hybrid groups of AWS-LC in FIPS mode; a FIPS build of nginx or HAProxy with AWS-LC.

### 4.8 A second KEM family: HQC (read 2026-12-04)

Reason: ML-KEM and ML-DSA rest on one assumption family (section 1.6). HQC is a code-based KEM, so it is a second line of defense for key exchange. **No released production TLS library has HQC today. No profile holds an HQC group.**

| Item | Status | Level | Source |
|---|---|---|---|
| NIST standard | NIST selected HQC on 2025-03-11 (NIST IR 8545). No FIPS exists, draft or final. The NIST project page says the standardization "is underway". | P | csrc.nist.gov: the PQC project page, the FIPS list, the news item of 2025-03-11 |
| OpenSSL 3.5.10, 3.6.5, 4.0.4, 4.1.1 | No HQC: no KEM and no TLS group. A draft pull request (openssl/openssl #30413, key management only) waits on a feature branch for the NIST standard. | P | The source and `CHANGES.md` at each tag; the pull request |
| AWS-LC 5.15.0 | No HQC. | P | The source at the tag |
| BoringSSL (main, 2026-12-04) | No HQC. | P (the GitHub mirror) | `include/openssl/ssl.h` |
| rustls 0.23.48, aws-lc-rs 1.19.0 | No HQC. | P | The source at each tag |
| Go 1.27.4 | No HQC package, no TLS group, no proposal. | P | `src/crypto` at the tag; the issue search |
| IANA TLS Supported Groups | No HQC entry (registry of 2026-11-05). | P | The registry CSV |
| IETF | `draft-preussmattsson-tls-hqckem-03` (2026-10-20): an individual draft, not adopted by the TLS working group. Nine groups, with ML-KEM and HQC hybrids among them. No code point. | P | datatracker.ietf.org |
| Open Quantum Safe | liboqs 0.16.0 and oqs-provider 0.12.0 offer HQC groups with code points that the project chose, and that changed in November 2026. The project says: do not use it in production. | P | The release notes and `ALGORITHMS.md` at each tag |

The absence results come from a word search for "HQC" in the named files and issue lists. Not verified: the NIST target date for the draft standard.

**Watch item.** Read these again at each update of this file: the NIST FIPS list (a FIPS for HQC), the OpenSSL pull request #30413, and the IANA registry. The project adds an HQC group to a profile only after a release of an upstream library has it and a test of this project has negotiated it. The project does not use Open Quantum Safe in an image (hard rule 2 and its own warning).

## 5. Existing tools (do not rebuild)

| Tool | What it does | License |
|---|---|---|
| pqcscan (Anvil Secure) | Scans TLS and SSH services for PQ algorithm support. Rust. | BSD-2-Clause |
| QU.I.R.K. (`quirk-scanner`) | Agentless inventory across TLS, SSH, JWT, containers, Git, cloud. CycloneDX CBOM output. | Check repo |
| pqaudit | TLS readiness score against NIST IR 8547 and CNSA 2.0. CBOM output. | Check repo |
| qryx | CBOM with CI drift gates. | Check repo |
| QRAMM TLS Analyzer | TLS analysis with PQ focus. | Check repo |
| ssh-audit | SSH configuration audit. | MIT |
| Mozilla SSL Configuration Generator | TLS configs per server. No PQ profiles confirmed. | MPL-2.0 |
| Open Quantum Safe (liboqs, oqs-provider) | PQ algorithms for OpenSSL 3.0–3.4. Research grade, not for production by its own statement. | MIT |

Before you write a component, check whether one of these tools can do it. Prefer a contribution upstream.

## 6. Profiles

All tools in this project use the same three profiles.

| Profile | TLS groups, in order | Minimum TLS | Cipher suites | Use |
|---|---|---|---|---|
| `pq-required` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | 1.3 | AES-256-GCM, ChaCha20-Poly1305 | **Default (2026-12-04).** Refuse every classical handshake. |
| `compat` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `secp384r1` | 1.2 (1.3 preferred) | AES-256-GCM, ChaCha20-Poly1305 | An explicit choice of the user. PQ for modern clients; old clients connect with no protection of the key exchange. |
| `cnsa` | `MLKEM1024`, then `SecP384r1MLKEM1024` (two tiers) | 1.3 | AES-256-GCM only | Nearest match to CNSA 2.0. Verify library support first. |

Cipher suite names in `profiles.toml`: `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` for TLS 1.3; the ECDHE suites with AES-256-GCM or ChaCha20-Poly1305 for TLS 1.2.
No profile permits AES-128, CBC suites, or a suite with SHA-1.

Rules:
- A profile is an ordered list of tiers. A server must use a group from the first tier that has a common group with the client, even when the client sends a key share for a later tier only. For `compat`, tier 1 is the hybrid groups and tier 2 is the fallback list. OpenSSL-based servers need the `/` tuple separator for this. See section 4.2.1.
- A server that does not support a group in the list omits that group. Caddy 2.11.9 and Envoy 1.39.6 support `X25519MLKEM768` only. A tool never renders a tier 1 that is empty; it refuses.
- `cnsa` works on nginx, HAProxy, and Apache httpd with OpenSSL 3.5 (T). Caddy cannot do it. Envoy negotiates `MLKEM1024` and rejects the name `SecP384r1MLKEM1024` at config load (T, 2026-12-04); the Envoy image refuses `cnsa` because of the cipher limit below. Traefik is not tested for the full list. A default OpenSSL 3.5 client fails against a `cnsa` server, because it does not offer `SecP384r1MLKEM1024`. Browser behavior against `cnsa` is not verified.
- The cipher list is part of the profile. nginx and HAProxy enforce it in TLS 1.3 and TLS 1.2 (T). Caddy and Envoy enforce it in TLS 1.2 only; they accept `TLS_AES_128_GCM_SHA256` in TLS 1.3 and no setting changes that (T). See section 4.2.4. Each tool states this limit. `cnsa` is not available on Caddy and Envoy for this reason also.
- **The default profile of every tool is `pq-required` (user decision, 2026-12-04; section 1.6).** A tool applies `compat` only when the user names it. Before this date the default was `compat`.
- A tool that applies `compat` says in plain words that the fallback connections are not protected: the startup line of an image (IMG-R23) and the comment in a generated config (spec 02).
- The fallback list in `compat` is a setting. The default is `secp384r1`, and it excludes `X25519` and `secp256r1` as standalone groups. This is a compatibility choice (section 1.4). Every classical group has the same standing: none protects the key exchange.
- `compat` permits TLS 1.2. Every TLS 1.2 cipher suite of the profiles uses classical key exchange (ECDHE). A TLS 1.2 connection is a classical connection, with any cipher. `pq-required` and `cnsa` refuse TLS 1.2.
- A profile is one data file (`profiles.toml`) that all tools read. One change updates every tool.
- The `cnsa` profile makes no compliance claim. It is a best effort.

### 6.1 The CNSA 2.0 TLS draft and the `cnsa` profile (P, read 2026-12-03)

Source: `draft-becker-cnsa2-tls-profile-06` (30 October 2026). It is an individual Internet-Draft by NSA authors, with intended status Informational. The IETF does not endorse it. It can change.

What the draft requires for a CNSA-compliant TLS 1.3 connection:

| Item | Rule in the draft |
|---|---|
| Key exchange | `MLKEM1024` only (codepoint 0x0202). The client puts it first. The server selects it, and "MUST NOT" accept any other group. |
| Hybrid groups | The draft names none. The rule above excludes them: a connection with `SecP384r1MLKEM1024` is not CNSA-compliant. |
| Cipher suite | `TLS_AES_256_GCM_SHA384` only. |
| Signatures and certificates | ML-DSA-87 only, for the certificate and for the handshake signature. No RSA and no ECDSA. |
| TLS version | 1.3 only. A TLS 1.2 connection "cannot be CNSA compliant". |
| Early data | Forbidden. |

**Decision (user, 2026-12-04).** The `cnsa` profile puts pure `MLKEM1024` first, in its own tier. The hybrid `SecP384r1MLKEM1024` is the second tier.
A client that offers `MLKEM1024` gets it, also when it sends a key share for the hybrid group only. A client with no pure ML-KEM gets the hybrid group; that connection does not match the draft.
Before this date the profile had the hybrid group first.
Two facts do not change: the profile makes no compliance claim, and a public CA cannot issue an ML-DSA-87 certificate (section 4.6), so no public site can meet the draft today.

## 7. Known limits (state these in every user-facing README)

1. PQ key exchange protects confidentiality. It does not protect authentication. Certificates stay classical on the public web: a public CA cannot issue a PQ certificate (section 4.6), and no setting changes that. A classical certificate is the weakest part of a PQ connection.
2. A front proxy protects the client-to-proxy hop only. The proxy-to-backend hop needs its own protection.
3. The `compat` profile permits classical handshakes for old clients. Those connections have no PQ protection: they have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.
4. Hybrid handshakes are larger. Some old network devices drop them.
5. These tools do not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard.
6. A classical certificate can be forged by an attacker who can attack its signature algorithm; the size of the key does not change that. PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live. With a classical certificate, the certificate is the weakest part of the connection.
7. A secret that crossed a classical connection before the change stays exposed. These tools protect new connections only. Rotate such secrets.

## 8. Audience

- **Startups:** one or two engineers own infrastructure. They need a working default in minutes.
- **Enterprise teams:** platform and security teams. They need policy control, evidence for auditors, FIPS awareness, and staged rollout.

Deployment targets, in priority order: Docker and Compose, Kubernetes, Debian and Ubuntu hosts, RHEL-family hosts.

## 9. Glossary

- **PQ**: post-quantum. The name of the NIST algorithm family (ML-KEM, ML-DSA, SLH-DSA) and of the protection that these algorithms give. No efficient attack on them is known, with a classical or with a quantum computer. The project keeps the name and the term. The attacker in the threat model needs no quantum computer (section 1.6).
- **classical**: RSA, finite-field Diffie-Hellman, elliptic curve algorithms. Under section 1.6, all of them have the same standing, at every key size.
- **hybrid group**: a TLS group that combines one classical and one PQ algorithm.
- **negotiated group**: the group a real handshake selected.
- **profile**: a named policy from section 6.
- **probe**: the tool from spec 11 that makes a handshake and reports the negotiated group.
- **classical fallback**: a connection that negotiated a classical group on a server that offers a hybrid group.
- **NSS**: National Security Systems.
- **CNSA 2.0**: the NSA algorithm suite for NSS.
- **CBOM**: cryptographic bill of materials.

## 10. Verify before build

A planner must confirm these items against primary sources before the related work starts.

1. The exact nginx, HAProxy, Caddy, and Envoy versions and their default group lists. **Done 2026-12-02 (T)** for the current official images. See section 4.2. Minimum versions are still not verified.
2. The HAProxy claim that only vendor-built packages include hybrid groups. **Done (T): the claim is false** for a source build against OpenSSL 3.5.9.
3. The log variable for the negotiated group in each proxy. **Done (T).** See section 4.2.2. Caddy, Traefik, and Apache httpd have none.
4. Whether nginx `$ssl_curve` prints the hybrid group name or a hex codepoint. **Done (T): the name.**
5. `openssl s_client` output format for the negotiated group. **Done (T)** for 3.5.9 and 4.1.0. See section 4.2.3. Version 4.0 is not tested.
6. OpenSSL support for `SecP384r1MLKEM1024` and pure `MLKEM1024` as TLS groups. **Done (T): both work** as server and client in 3.5.9 and 4.1.0.
7. rustls current default group order and ML-DSA support. **Done (T)** for rustls 0.23.47. See section 4.1 and spec 11.
8. Python `ssl` API for group selection, per Python version.
9. OpenSSH 10.4+ ML-DSA key type name and status. **Done 2026-12-04 (P).** See section 4.5: `ssh-mldsa44-ed25519`, enabled in 10.6.
10. The relation between RFC 9954 and RFC 10024.
11. OpenSSL versions in RHEL 9, RHEL 10, Ubuntu 26.04, Alpine, and Amazon Linux 2023.
12. The NSA advisory text. **Done 2026-12-03 (P).** The user downloaded the PDF. See sections 1.2 and 1.3.
13. The Internet-Draft `draft-becker-cnsa2-tls-profile`, which the advisory cites for TLS 1.3. **Done 2026-12-03 (P)** for revision 06. See section 6.1. The user decided the `cnsa` group order on 2026-12-04 (section 6.1).

## 11. Sources

- Joint statement, CISA copy (read directly): https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
- NSA advisory PDF (blocked for automated clients; read from a copy that the user downloaded on 2026-12-03): https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- NSA press release (blocked for automated clients): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- Company joint statement: https://openai.com/index/joint-statement-post-quantum-cryptography/
- Valsorda analysis: https://words.filippo.io/nsa-advisory/
- VentureBeat coverage: https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers
- RFC 10024: https://www.rfc-editor.org/info/rfc10024/
- Cloudflare PQC support matrix: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/index.md
- nginx PQC post: https://blog.nginx.org/blog/pqc-nginx
- HAProxy PQC guide: https://cdn.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy
- Envoy versions (HashiCorp Consul docs): https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum
- Istio settings (Red Hat docs): https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.3/html/installing/ossm-pqc-install
- OpenSSH release notes: https://www.openssh.org/releasenotes.html
- OpenSSL ML-DSA docs: https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/
- rustls defaults: https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs
- Let's Encrypt Merkle Tree Certificates (secondary): https://postquantum.com/security-pqc/lets-encrypt-merkle-tree-mtc-post-quantum/
- AWS Private CA ML-DSA: https://aws.amazon.com/about-aws/whats-new/2025/11/aws-private-ca-post-quantum-digital-certificates
- pqcscan: https://www.helpnetsecurity.com/2025/07/14/pqcscan-open-source-post-quantum-cryptography-scanner/
- QU.I.R.K.: https://pypi.org/project/quirk-scanner
- pqaudit: https://docs.rs/crate/pqaudit/0.2.0/source/README.md
- ingress-nginx retirement: https://kubernetes.io/blog/2025/11/11/ingress-Nginx-retirement/
- NIST CMVP certificate 5586 (OpenSSL FIPS Provider): https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586
- NIST CMVP certificate 5298 (AWS-LC 3): https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298
- OpenSSL FIPS Provider 3.5.9 security policy (read 2026-12-04): https://www.openssl-library.org/source/fips-doc/openssl-3.5.9-security-policy-2026-11-18.pdf
- OpenSSL source page, FIPS table: https://www.openssl-library.org/source/

## 12. Test record, 2026-12-02

Method: each proxy ran from its official image on a Docker network (linux/arm64). The certificate was a self-signed ECDSA P-384 certificate.
The client was `openssl s_client` and `curl` 8.14.1, both on OpenSSL 3.5.9, in a `debian:trixie-slim` container. A second client was OpenSSL 4.1.0 on macOS.
Each test read the negotiated group from the client output. For nginx, HAProxy, and Envoy, the access log gave the same group.
The linux/amd64 images are not tested.

| Image | Digest |
|---|---|
| `nginx:mainline` (1.31.10) | `sha256:6a3df739b6312289e87d70947d900669c1b3087474ece5814b9c01bbf2e6dde3` |
| `nginx:stable` (1.30.8) | `sha256:755983e0e0e568e4c86297cc91485d7a6f9fb73e42d8a19cdba3eac9e8b8cfc9` |
| `haproxy:3.3` (3.3.19) | `sha256:2aefaa367bd4e2f4498733c5a4aeda0cdf90f6d66af228328e968f7cafe77540` |
| `haproxy:lts` (3.4.9) | `sha256:39bdd1c7c84c0ecdf74a3c72163195d2debbb6aeb0518059cb9bd88763fa38ac` |
| `caddy:2` (2.11.9) | `sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b` |
| `envoyproxy/envoy:v1.39-latest` (1.39.6) | `sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed` |
| `httpd:2.4` (2.4.71) | `sha256:eef26a140e2817b6d9fa9b9eba883eb79b5a40032ca988503c8f7e40f90d0959` |
| `traefik:v3` (3.8.0) | `sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17` |

Results per profile. "Classical-only client" offers `secp384r1:X25519:secp256r1`.

| Proxy | `compat`: hybrid client | `compat`: classical-only client | `pq-required`: classical-only client | `cnsa` list |
|---|---|---|---|---|
| nginx (both) | `X25519MLKEM768` | `secp384r1` | Handshake failure, alert 40 | `SecP384r1MLKEM1024` and `MLKEM1024` negotiate |
| HAProxy (both) | `X25519MLKEM768` | `secp384r1` | Alert 40 | Both negotiate |
| Apache httpd | `X25519MLKEM768` | `secp384r1` | Alert 40 | `SecP384r1MLKEM1024` negotiates |
| Caddy | `X25519MLKEM768` | `secp384r1` | Alert 40 | Not possible |
| Traefik | `X25519MLKEM768` | `secp384r1` | Alert 40 | `SecP384r1MLKEM1024` negotiates |
| Envoy | `X25519MLKEM768` | `secp384r1` (logged as `P-384`) | Alert 40 | Not tested |

All servers refuse TLS 1.1 from an OpenSSL 3.5 client. That client cannot offer TLS 1.1 at its default security level, so this is not a proof for the server.

