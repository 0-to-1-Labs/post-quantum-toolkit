# Private PKI with ML-DSA

PQ key exchange does not protect authentication. A forged classical certificate is a near-term threat: an attacker who can attack the signature algorithm can forge the certificate and intercept the connection live.
A classical certificate is the weakest part of a PQ connection.
On the public web, certificates stay classical: a public CA cannot issue a PQ certificate. The public web has no fix today, and this toolkit has none.
Inside your organization the situation is different: you control the CA, the servers, and the clients.
Internal mTLS can move to ML-DSA certificates now.

This part of the toolkit is a reference private PKI that issues ML-DSA certificates. It is built from software that exists; the toolkit has no CA implementation of its own.

<!-- TODO: this page follows specs/08-private-pki-mldsa.md, whose scope depends on the Part 1 compatibility result. Confirm each section against the final implementation. -->

## First: what accepts an ML-DSA certificate?

An ML-DSA certificate helps only if your servers and clients accept it. The project publishes a compatibility table: which servers, clients, and languages complete a handshake with an ML-DSA certificate chain, with versions and test dates.

Each result below is one real TLS 1.3 handshake from the test suite. The data file is `pki-matrix.toml` in the repository root.
A server row means: the server sent that chain, and an `openssl s_client` that trusts only the root completed the handshake.
The chains: a classical control chain (ECDSA P-384); an ML-DSA chain (ML-DSA-87 root, ML-DSA-65 issuing CA and leaf); and the same chain under an SLH-DSA root.

<!-- pki-matrix:start (made from pki-matrix.toml; do not edit) -->

Servers:

| Name | Version | TLS library | Classical chain (control) | ML-DSA chain | SLH-DSA root | Tested | Note |
|---|---|---|---|---|---|---|---|
| `pqtk-caddy` | Caddy 2.11.9 | Go 1.27.3 crypto/tls | pass | pass | pass | 2026-12-05 | Needs the seed-only form of the ML-DSA private key. |
| `pqtk-envoy` | Envoy 1.39.6 | BoringSSL | pass | pass | pass | 2026-12-05 | Needs the seed-only form of the ML-DSA private key. |
| `pqtk-haproxy` | HAProxy 3.3.19-0cd243e | OpenSSL 3.5.9 | pass | pass | pass | 2026-12-05 |  |
| `pqtk-nginx` | 1.31.10 | OpenSSL 3.5.9 | pass | pass | pass | 2026-12-05 |  |

Clients:

| Name | Version | TLS library | Classical chain (control) | ML-DSA chain | SLH-DSA root | Tested | Note |
|---|---|---|---|---|---|---|---|
| `Go net/http` | Go net/http go1.27.4 | crypto/tls go1.27.4 | pass | fail | fail | 2026-12-05 | remote error: tls: handshake failure |
| `Java HttpClient (Bouncy Castle JSSE)` | Java HttpClient 25.0.5.1+2-LTS | Bouncy Castle JSSE 1.87 | pass | fail | fail | 2026-12-05 | javax.net.ssl.SSLException: org.bouncycastle.tls.TlsFatalAlertReceived: handshake_failure(40) |
| `Java HttpClient (Bouncy Castle JSSE, signature schemes set)` | Java HttpClient 25.0.5.1+2-LTS | Bouncy Castle JSSE 1.87, signature schemes set | pass | pass | fail | 2026-12-05 | javax.net.ssl.SSLException: org.bouncycastle.tls.TlsFatalAlert: internal_error(80); Handshake message length exceeds the maximum: certificate(11), 37624 > 32768 |
| `Java HttpClient (JDK provider)` | Java HttpClient 25.0.5.1+2-LTS | JSSE (the JDK provider) | pass | fail | fail | 2026-12-05 | javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure |
| `Node.js https` | Node.js https v24.23.0 | OpenSSL 3.5.9 | pass | pass | pass | 2026-12-05 |  |
| `Python ssl` | Python urllib 3.14.10 | OpenSSL 3.5.9 29 Sep 2026 | pass | pass | pass | 2026-12-05 |  |
| `curl (OpenSSL)` | curl 8.14.1 | OpenSSL/3.5.9 | pass | pass | pass | 2026-12-05 |  |
| `pqtk-caddy (backend hop)` | Caddy 2.11.9 | Go 1.27.3 crypto/tls | pass | pass | fail | 2026-12-05 | x509: certificate signed by unknown authority |
| `pqtk-envoy (backend hop)` | Envoy 1.39.6 | BoringSSL | pass | pass | fail | 2026-12-05 | upstream connect error or disconnect/reset before headers |
| `pqtk-haproxy (backend hop)` | HAProxy 3.3.19-0cd243e | OpenSSL 3.5.9 | pass | pass | pass | 2026-12-05 |  |
| `pqtk-nginx (backend hop)` | 1.31.10 | OpenSSL 3.5.9 | pass | pass | pass | 2026-12-05 |  |
| `pqtk-probe (rustls)` | pqtk-probe 0.1.0 | rustls with aws-lc-rs | pass | pass | fail | 2026-12-05 | the TLS handshake failed: invalid peer certificate: UnsupportedSignatureAlgorithmContext |

<!-- pki-matrix:end -->

A server does not check its own chain. So a server row for "SLH-DSA root" says nothing about a client of the same software: Go, rustls, BoringSSL, and AWS-LC clients cannot verify a chain under an SLH-DSA root today.
Caddy and Envoy read an ML-DSA private key only in the seed-only form. OpenSSL writes another form by default. Convert the key once:

```
openssl pkey -in key.pem -provparam ml-dsa.output_formats=seed-only -out key-seed.pem
```

What the client rows show, with default client settings (tested 2026-12-05):

- **Clients with OpenSSL 3.5 pass with both chains:** curl, Python, Node.js, and nginx and HAProxy on the backend hop.
- **Go 1.27.4 fails against an OpenSSL server with an ML-DSA chain.** Go 1.27.4 leaves ML-DSA out of one TLS extension on purpose, and an OpenSSL server (nginx, HAProxy) then sends no chain. The same client passes against `pqtk-caddy` and `pqtk-envoy`. Go 1.27.3 does not have this behavior. See `specs/upstream-gaps.md`, UG-14.
- **Java fails with default settings.** With Bouncy Castle 1.87 and the system property `jdk.tls.client.SignatureSchemes` (the ML-DSA schemes first), the client passes with an ML-DSA chain. The property has no effect with the JDK provider of JDK 25.
- **A root with SLH-DSA limits the clients more.** Go, rustls, and BoringSSL clients cannot verify it. The Bouncy Castle client refuses the large certificate message.
- **A Python client refuses a CA certificate with no key usage extension.** Set `keyUsage` on each CA certificate.

So an nginx or HAProxy with an ML-DSA certificate only refuses common service clients today. Until that changes, one listener can serve a classical and an ML-DSA certificate; see "Move from a classical PKI".
The sizes of each chain type, and what they add to a handshake, are in [Certificate chain sizes](pki-sizes.md).

`pqtk-probe` reports the signature algorithm of each certificate in the chain, and its class. It completes a handshake with an ML-DSA certificate.

## The reference CA

A two-level hierarchy:

```mermaid
flowchart TD
    root["Root CA<br/>offline, ML-DSA-87"] --> issuing["Issuing CA<br/>online, ML-DSA-65 by default"]
    issuing --> leaf1["Leaf certificate<br/>7 days or less"]
    issuing --> leaf2["Leaf certificate<br/>7 days or less"]
```

- **Root CA:** offline, ML-DSA-87 by default. Its private key never exists on a networked machine. The docs describe the key ceremony.
- **Issuing CA:** online. It issues short-lived leaf certificates, with automated renewal.
- **Revocation:** short lifetimes first. A CRL or OCSP where you need one.

The parameter sets are settings. A `cnsa` option uses ML-DSA-87 at every level.

### Option: an SLH-DSA root

The scripted setup can create the root with SLH-DSA in place of ML-DSA. The option is off by default.

- **The reason:** SLH-DSA needs hash functions only. ML-DSA rests on a lattice problem, so an SLH-DSA root does not depend on that assumption.
  A root signs seldom, so the large signature (29,792 bytes for `SLH-DSA-SHA2-256s`) and the slow signing cost little.
- **The limit:** every client must verify the SLH-DSA signature of the root on the issuing CA certificate.
  Go, rustls, BoringSSL, and AWS-LC clients cannot verify it today. Caddy and Traefik (Go) and Envoy (BoringSSL) are in that group.
  OpenSSL 3.5 has the algorithm, but the project has not tested chain verification in a TLS handshake.
- **So it is an option, not the default.** It is for a fleet of OpenSSL-based clients, and only after a handshake test proves it there.

<!-- TODO: add the handshake result for a chain with an SLH-DSA root when the compatibility table exists (PKI-R14). Add the cross-signed issuing CA (an ML-DSA root and an SLH-DSA root) when Part 1 of specs/08-private-pki-mldsa.md has tested it. -->

### Backends

| Backend | For |
|---|---|
| OpenSSL 3.5 command line | Learning, and small teams. A scripted setup creates the hierarchy. |
| An open source CA | A team that runs its own CA service. |
| AWS Private CA, through a Terraform module | A team that prefers a managed CA. |

<!-- TODO: name the open source CA when its ML-DSA support is released (step-ca: merged and not released on 2026-12-04; specs/00-context.md section 4.6). -->

The OpenSSL backend is a reference. Production use needs key protection that fits your organization.

## Move from a classical PKI

During the move, a server must serve old clients and new clients.

| Option | Notes |
|---|---|
| Two certificates on one listener | The server selects by the signature algorithms that the client offers. Where the proxy supports it. |
| Two listeners, or two server names | Simple. More configuration. |

Tested on 2026-12-05 with a classical (ECDSA P-384) and an ML-DSA-65 certificate on one listener:

| Proxy | How you add the second certificate | A client with both kinds of algorithm gets |
|---|---|---|
| nginx 1.31.10 | A second `ssl_certificate` and `ssl_certificate_key` pair | The ML-DSA chain |
| HAProxy 3.3.19 | Two `default-crt` entries on the `bind` line | The classical chain |
| Envoy 1.39.6 | A second entry in `tls_certificates` | The classical chain |
| Caddy | Not tested | |

With each of the three, a client with classical algorithms only gets the classical chain, and a client with ML-DSA only gets the ML-DSA chain.
The images have no setting for a second certificate yet. Put it into your own config template (`PQTK_CONFIG`).

Know two limits:

- **A connection with the classical chain has a classical certificate.** It has no protection against a forged classical certificate. Use the two certificates for the move only.
- **HAProxy and Envoy give the classical chain to a client that offers both.** That client gets the ML-DSA chain only after it stops its classical offer, or after you remove the classical certificate. HAProxy has no setting for the order.

For HAProxy, do not use two `crt` entries. With them, a client that sends no server name gets the first certificate only, and a client that cannot use it fails.

The cutover plan, with a rollback step at each stage:

1. Add the new ML-DSA root to every trust bundle. The bundles carry both roots.
2. Issue both certificates.
3. Measure with [the monitor](monitor.md): its report gives the share of connections per certificate class.
4. When no client needs the classical chain, remove the classical root.

## Kubernetes

<!-- TODO: add the cert-manager `Issuer` example, or the external issuer, when cert-manager ML-DSA support is verified. -->

Certificates reach a workload through a `Secret`. See [Kubernetes](kubernetes.md).

## Where ML-DSA is not possible

Where a system cannot use ML-DSA, no fix exists for that system today.
RSA 3072 or P-384 for roots is a compatibility choice from the NSA advisory. It is not a safe state: an attacker who can attack the signature algorithm forges such a certificate also, and a larger key does not change that.
`pqtk-probe` reports such a certificate as `classical`.
See [Certificates](certificates.md).

## Limits

- **Private PKI only.** A public CA cannot issue an ML-DSA certificate for a website today. A public site must use a classical certificate, and the toolkit has no fix for that.
- While a trust bundle carries the classical root, an attacker who can attack its signature algorithm can forge a certificate that the client accepts. Remove the classical root when no client needs it.
- An ML-DSA signature is larger than a classical one. The handshake grows, and that can affect latency and old network devices. The docs record the handshake size for each parameter set.
- Hardware security modules are not integrated. The docs describe the interface.
- Code signing and firmware signing are not covered.
- The scripts never print a private key, and they set restrictive file permissions.
