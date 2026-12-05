# Concepts

This page explains the ideas behind the toolkit. You do not need to be a cryptographer to read it.

## Why post-quantum, and why now

Most encrypted connections start with a key exchange: the two sides agree on a secret, and that secret protects the traffic.
The key exchanges in common use are **classical**: RSA, finite-field Diffie-Hellman, and elliptic curves.
**Post-quantum (PQ)** is the name of the NIST algorithm family ML-KEM, ML-DSA, and SLH-DSA, and of the protection it gives. No efficient attack on these algorithms is known.

### What happened in December 2026

- On 2026-12-01, NSA published the advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956).
  It tells the owners of National Security Systems to accelerate the PQ transition now.
- ONCD, NSA, and CISA released a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
  It says that recent advances "do not present an immediate and widespread threat to that cryptography."
- Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle signed a [statement](https://openai.com/index/joint-statement-post-quantum-cryptography/) that supports the guidance.

### What is known, and what is not

- **Known:** the advisory lists six actions, with "quick wins with the broadest reach first". Action 2 is: move TLS services to TLS 1.3 and enable PQ settings where they are available.
- **Known:** no government or company document names a broken algorithm.
- **Not known:** whether 256-bit elliptic curves (P-256, X25519, Ed25519) are weaker than the public believed.
  One cryptographer [infers that from the advisory](https://words.filippo.io/nsa-advisory/). A second reading says that the advisory's list is routine compliance language. NSA has confirmed neither reading.

The toolkit does not select a reading. Its design does not depend on one:

- Every classical algorithm has the same standing. None protects against an attack on classical key exchange. A larger key or curve is not safer.
- The default profile, `pq-required`, refuses every classical handshake.
- The fallback of `compat` is `secp384r1` for a compatibility reason only: it is the CNSA 1.0 choice that old client fleets follow. The fallback list is a setting.

### The six actions of the advisory

The advisory orders its actions "to emphasize quick wins with the broadest reach first".

| Advisory action | Toolkit part |
|---|---|
| 1. Inventory where cryptography is used | None. Existing scanners do this. |
| 2. Move TLS services to TLS 1.3 with approved profiles | [Proxy images](proxy-images.md), [config generator](config-generator.md), [probe](probe.md) |
| 3. Stand up PQC certificate authorities | [Private PKI with ML-DSA](private-pki.md) |
| 4. Replace certificates, PKI, and code signing | None |
| 5. Update software, then lock each product to the profile | [Distro remediation](distro-remediation.md), [CI gate](ci-gate.md) |
| 6. Triage systems that cannot upgrade, add live detection | [Fallback monitor](monitor.md) |

[`specs/00-context.md`](../specs/00-context.md) has the advisory text with page numbers, and every source.

## The threats

![Six threats and what the toolkit does about each](assets/threat-coverage.svg)

Two threats need different fixes. Keep them apart:

| | Harvest now, decrypt later | Forged authentication |
|---|---|---|
| What the attacker does | Records your traffic today. Decrypts it when an attack on classical key exchange is practical. | Computes a classical signature key. Then impersonates your server in a live connection. |
| What it attacks | The key exchange | The certificate |
| When the damage starts | Today, for data that must stay secret for years | At the time of the attack. No date is known, so plan for it now. |
| The fix | A PQ or hybrid key exchange | PQ signatures in certificates |
| Can you fix it now? | Yes. It is a server setting. | Not on the public web. A public CA cannot issue a PQ certificate. |

This toolkit starts with the first threat, because the fix is available and the damage has already started.
The second threat is at the same level. A classical certificate is the weakest part of a PQ connection, and the public web has no fix today.
Where you control the CA, the servers, and the clients, see [Private PKI with ML-DSA](private-pki.md).

## The hybrid group

A TLS 1.3 key exchange uses a **group**. A **hybrid group** combines one classical algorithm and one PQ algorithm.

![How a hybrid group protects a session](assets/hybrid-key-exchange.svg)

A hybrid group is safe because of its PQ part only. Do not count the classical part as protection.
The toolkit uses hybrid groups because browsers and OpenSSL 3.5 offer them by default.

| Group | Parts | Use |
|---|---|---|
| `X25519MLKEM768` | X25519 + ML-KEM-768 | The web default. Browsers and OpenSSL 3.5 offer it. |
| `SecP256r1MLKEM768` | P-256 + ML-KEM-768 | For environments that require a NIST curve. |
| `SecP384r1MLKEM1024` | P-384 + ML-KEM-1024 | The nearest hybrid to CNSA 2.0. |
| `MLKEM1024` | ML-KEM-1024 only | A pure PQ group. Not a hybrid. The `cnsa` profile puts it first. |

All three hybrid groups are in RFC 10024. ML-KEM is the NIST standard FIPS 203.

## The negotiated group

A server can **support** a hybrid group and still not **use** it for your connection.
The client and the server each have a list. The handshake selects one group. That one is the **negotiated group**.

The negotiated group is the only proof of PQ key exchange. These things are not proof:

- A config file that names a hybrid group.
- A scanner that says the server supports a hybrid group.
- A vendor statement.

Each tool in this toolkit reads the negotiated group from a completed handshake.

## The preference trap

This is the most common way to have a correct-looking config and a classical connection.

A TLS 1.3 client sends a list of groups, and a **key share** for one or two of them.
In the project's test, an OpenSSL 3.5 server with a plain `:` list selected the group of the key share.
So a client that lists the hybrid group, but sends a key share for a classical group only, gets a classical connection.
Both sides support the hybrid group, and they do not use it.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server with OpenSSL 3.5
    Note over C: Offers secp384r1 and X25519MLKEM768.<br/>Sends a key share for secp384r1 only.

    Note over C,S: Case 1. The group list uses a colon between the tiers.
    C->>S: ClientHello
    S-->>C: ServerHello with secp384r1
    Note over C,S: Result: a classical connection.

    Note over C,S: Case 2. The group list uses a slash between the tiers.
    C->>S: ClientHello
    S-->>C: HelloRetryRequest for X25519MLKEM768
    C->>S: ClientHello with a hybrid key share
    S-->>C: ServerHello with X25519MLKEM768
    Note over C,S: Result: a hybrid connection.
```

The two group lists, as tested on nginx 1.31.10 with OpenSSL 3.5.9:

| `ssl_ecdh_curve` value | Result for that client |
|---|---|
| `X25519MLKEM768:SecP256r1MLKEM768:secp384r1` | `secp384r1` (classical) |
| `X25519MLKEM768:SecP256r1MLKEM768/secp384r1` | `X25519MLKEM768` (hybrid) |

The `/` is the OpenSSL 3.5 **tuple separator**. It splits the list into tiers.
The server uses the first tier that has a group in common with the client, and asks the client for a new key share when necessary.
The same holds for HAProxy `curves` and Apache httpd `SSLOpenSSLConfCmd Groups`.
Caddy, Traefik, and Envoy prefer the server's first common group with a plain ordered list.

What the toolkit does about it:

- The images and the generator render the `/` for the OpenSSL-based servers.
- The probe runs a **preference test**: one more handshake for each classical key share that it can send. `server_prefers_hybrid` is the result.
- `pqtk-probe check` fails when the server selects a classical group in one of those handshakes.

## Cipher suites

The key exchange is one part of a connection. The **cipher suite** protects the data after it.
Each profile permits AES-256-GCM and ChaCha20-Poly1305 only (`cnsa`: AES-256-GCM only). No profile permits AES-128.

Not every server can enforce that in TLS 1.3. See [the limit for Caddy, Traefik, and Envoy](limits.md#cipher-suites-in-tls-13).

## Certificate strength

The probe gives the server certificate a strength: `pq`, `classical`, or `weak`.
`classical` means a classical certificate with a current key size and hash. It is a compatibility class, not a safe state.
`weak` means weak against the attacks of today.
Most public certificates are `weak` today. That is a finding, not a failure. [Certificates](certificates.md) explains the rule.

## Confidence levels

PQ support changes each month. The project marks each fact about other software:

| Mark | Meaning |
|---|---|
| **T** | Tested with a real handshake. |
| **P** | Read in a primary source. |
| **S** | From a secondary source only. |
| **U** | Not confirmed. |

A user page states a fact as tested only when it is **T**.

## Glossary

| Term | Meaning |
|---|---|
| **PQ** | Post-quantum: the name of the NIST algorithm family (ML-KEM, ML-DSA, SLH-DSA) and of the protection it gives. No efficient attack on them is known, with a classical or with a quantum computer. |
| **classical** | RSA, finite-field Diffie-Hellman, and elliptic curve algorithms. |
| **group** | The key exchange algorithm of a TLS handshake. |
| **hybrid group** | A TLS group that combines one classical and one PQ algorithm. |
| **negotiated group** | The group that a real handshake selected. |
| **key share** | The public value that a client sends for one group in its first message. |
| **profile** | A named policy: `pq-required` (the default), `compat`, or `cnsa`. |
| **tier** | One level of a profile's group list. The server uses the first tier that has a common group with the client. |
| **classical fallback** | A connection that negotiated a classical group on a server that offers a hybrid group. |
| **probe** | The tool that makes a handshake and reports the negotiated group. |
| **ML-KEM** | The NIST PQ algorithm for key establishment (FIPS 203). |
| **ML-DSA** | The NIST PQ algorithm for signatures (FIPS 204). |
| **SLH-DSA** | The NIST PQ algorithm for hash-based signatures (FIPS 205). |
| **CNSA 2.0** | The NSA algorithm suite for National Security Systems. |
| **NSS** | National Security Systems. |
