# Private PKI with ML-DSA

PQ key exchange does not protect authentication. A forged classical certificate is a near-term threat: an attacker who can attack the signature algorithm can forge the certificate and intercept the connection live.
A classical certificate is the weakest part of a PQ connection.
On the public web, certificates stay classical: a public CA cannot issue a PQ certificate. The public web has no fix today, and this toolkit has none.
Inside your organization the situation is different: you control the CA, the servers, and the clients.
Internal mTLS can move to ML-DSA certificates now.

This part of the toolkit is a reference private PKI that issues ML-DSA certificates. It is built from software that exists; the toolkit has no CA implementation of its own.

## First: what accepts an ML-DSA certificate?

An ML-DSA certificate helps only if your servers and clients accept it. The project publishes a compatibility table: which servers, clients, and languages complete a handshake with an ML-DSA certificate chain, with versions and test dates.

Each result below is one real TLS 1.3 handshake from the test suite. The data file is `pki-matrix.toml` in the repository root.
A server row means: the server sent that chain, and an `openssl s_client` that trusts only the root completed the handshake.
The chains: a classical control chain (ECDSA P-384); an ML-DSA chain (ML-DSA-87 root, ML-DSA-65 issuing CA and leaf); the same chain under an `SLH-DSA-SHA2-256s` root; and the cross-signed form of the reference CA, where the client trusts both roots (see "Option: an SLH-DSA root").

<!-- pki-matrix:start (made from pki-matrix.toml; do not edit) -->

Servers:

| Name | Version | TLS library | Classical chain (control) | ML-DSA chain | SLH-DSA root | Cross-signed, both roots | Tested | Note |
|---|---|---|---|---|---|---|---|---|
| `pqtk-caddy` | Caddy 2.11.9 | Go 1.27.3 crypto/tls | pass | pass | pass | pass | 2026-12-05 | Needs the seed-only form of the ML-DSA private key. |
| `pqtk-envoy` | Envoy 1.39.6 | BoringSSL | pass | pass | pass | pass | 2026-12-05 | Needs the seed-only form of the ML-DSA private key. |
| `pqtk-haproxy` | HAProxy 3.3.19-0cd243e | OpenSSL 3.5.9 | pass | pass | pass | pass | 2026-12-05 |  |
| `pqtk-nginx` | 1.31.10 | OpenSSL 3.5.9 | pass | pass | pass | pass | 2026-12-05 |  |

Clients:

| Name | Version | TLS library | Classical chain (control) | ML-DSA chain | SLH-DSA root | Cross-signed, both roots | Tested | Note |
|---|---|---|---|---|---|---|---|---|
| `Go net/http` | Go net/http go1.27.4 | crypto/tls go1.27.4 | pass | fail | fail | fail | 2026-12-05 | remote error: tls: handshake failure |
| `Java HttpClient (Bouncy Castle JSSE)` | Java HttpClient 25.0.5.1+2-LTS | Bouncy Castle JSSE 1.87 | pass | fail | fail | fail | 2026-12-05 | javax.net.ssl.SSLException: org.bouncycastle.tls.TlsFatalAlertReceived: handshake_failure(40) |
| `Java HttpClient (Bouncy Castle JSSE, signature schemes set)` | Java HttpClient 25.0.5.1+2-LTS | Bouncy Castle JSSE 1.87, signature schemes set | pass | pass | fail | pass | 2026-12-05 | Cross-signed: with the ML-DSA root only. With both roots the result changes from CA to CA. javax.net.ssl.SSLException: org.bouncycastle.tls.TlsFatalAlert: internal_error(80); Handshake message length exceeds the maximum: certificate(11), 37624 > 32768 |
| `Java HttpClient (JDK provider)` | Java HttpClient 25.0.5.1+2-LTS | JSSE (the JDK provider) | pass | fail | fail | fail | 2026-12-05 | javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure |
| `Node.js https` | Node.js https v24.23.0 | OpenSSL 3.5.9 | pass | pass | pass | pass | 2026-12-05 |  |
| `Python ssl` | Python urllib 3.14.10 | OpenSSL 3.5.9 29 Sep 2026 | pass | pass | pass | pass | 2026-12-05 |  |
| `curl (OpenSSL)` | curl 8.14.1 | OpenSSL/3.5.9 | pass | pass | pass | pass | 2026-12-05 |  |
| `pqtk-caddy (backend hop)` | Caddy 2.11.9 | Go 1.27.3 crypto/tls | pass | pass | fail | not tested | 2026-12-05 | x509: certificate signed by unknown authority |
| `pqtk-envoy (backend hop)` | Envoy 1.39.6 | BoringSSL | pass | pass | fail | not tested | 2026-12-05 | upstream connect error or disconnect/reset before headers |
| `pqtk-haproxy (backend hop)` | HAProxy 3.3.19-0cd243e | OpenSSL 3.5.9 | pass | pass | pass | not tested | 2026-12-05 |  |
| `pqtk-nginx (backend hop)` | 1.31.10 | OpenSSL 3.5.9 | pass | pass | pass | not tested | 2026-12-05 |  |
| `pqtk-probe (rustls)` | pqtk-probe 0.1.0 | rustls with aws-lc-rs | pass | pass | fail | pass | 2026-12-05 | the TLS handshake failed: invalid peer certificate: UnsupportedSignatureAlgorithmContext |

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

- **Root CA:** offline, ML-DSA-87 by default. Its private key never exists on a networked machine.
- **Issuing CA:** online, ML-DSA-65 by default. It issues short-lived leaf certificates.
- **Revocation:** short lifetimes first. A CRL where you need one.

The parameter sets are settings. `--profile cnsa` uses ML-DSA-87 at every level.

### The script: `pki/pqtk-ca.sh`

One shell script makes the hierarchy. It needs OpenSSL 3.5 or later and nothing else, so it runs on a machine with no network.
The script writes no cryptography: each key, request, certificate, and CRL comes from an `openssl` command.
It is a reference. Production use needs key protection that fits your organization.

The script replaces no file, makes no classical key, and stops with a reason when something is wrong.

#### 1. Make the root, on the offline machine

Put a long passphrase into a file that only you can read. Then:

```
pki/pqtk-ca.sh init-root --dir root --passfile root-pass.txt
```

OpenSSL encrypts the root key file with the passphrase. `--no-passphrase` is possible, as an explicit choice.

#### 2. Make the issuing CA key, on the online machine

```
pki/pqtk-ca.sh init-issuing --dir issuing
```

This writes the key and one request file, `issuing/ca.csr`. The key stays on this machine.

#### 3. Sign the request, on the offline machine

Take `ca.csr` to the root machine. Only this file goes there.

```
pki/pqtk-ca.sh sign-issuing --dir root --csr ca.csr --out issuing-ca.crt --passfile root-pass.txt
```

#### 4. Install the certificate, on the online machine

Take `issuing-ca.crt` and the root certificate `root/ca.crt` back (here with the name `root-ca.crt`). Only certificates come back.

```
pki/pqtk-ca.sh install-issuing --dir issuing --cert issuing-ca.crt --root root-ca.crt
```

The script verifies the certificate against the root and against the key of the directory. It installs nothing when a check fails.

#### 5. Issue a certificate

```
pki/pqtk-ca.sh issue --dir issuing --dns api.internal.example --out api-tls
```

| File in `api-tls` | Use |
|---|---|
| `tls.key` | The private key, mode 0400. Give it to the server user only. |
| `tls.crt` | The leaf certificate, then the CA certificates that a server sends. |
| `roots.crt` | What a client trusts. |

For a proxy image, set `PQTK_CERT` to `tls.crt` and `PQTK_KEY` to `tls.key`. The user with uid 101 must be able to read both.
Each of the four images serves such a certificate (tested): the self-test passes, and a client that trusts the root only connects.

- **The lifetime is 7 days by default.** `--days` changes it; above 7 days the script prints a `limit` line.
- **The key file has the seed-only form by default.** It is the one form that nginx, HAProxy, Caddy, and Envoy all read. `--key-form openssl` writes the default form of OpenSSL, for other software.
- **Repeat `--dns` for more names.** A name can start with `*.`.

#### 6. Renew

A renewal is `issue` again, into a new directory. Put the new files in place of the old ones, and send `SIGHUP` to the proxy container. The image runs its self-test again after the reload (tested with `pqtk-nginx`).
The script has no timer. Run it from the scheduler that you have, at about half of the lifetime.

#### 7. Revoke

```
pki/pqtk-ca.sh revoke --dir issuing --cert api-tls/leaf.crt
pki/pqtk-ca.sh crl --dir issuing --out issuing.crl
```

A CRL is valid for 7 days by default. A client rejects the certificate only if it reads the CRL. Check that for each of your clients. So the short lifetime is the first answer, and the CRL is the second.
The root can revoke the issuing CA in the same way, with `--dir root --passfile root-pass.txt`.

#### The root key ceremony

The root key signs a few times in its life. Treat each use as a ceremony:

1. Use a machine that has no network, and that never gets one. Check the `openssl version` on it: 3.5 or later.
2. Have two people present. One types; one reads each command and its output.
3. Run `init-root`. Write down the SHA-256 fingerprint of `root/ca.crt` (`openssl x509 -in root/ca.crt -noout -fingerprint -sha256`).
4. Carry the request in, and the certificates out, on a medium that you trust. Compare the fingerprint of the root certificate on the online machine with your note.
5. Store the root directory and the passphrase in two different places. A copy of both in one place is a root key with no passphrase.
6. Keep a log: who, when, which request, which serial number.

What the script does not do, and you must decide:

- **The issuing CA key has no passphrase.** It signs with no person present. Every reader of `issuing/ca.key` can issue certificates for your names. Protect that file and that machine.
- **No hardware security module.** A module keeps a key out of every file. The script has no setting for one.
- **No backup.** The script makes no copy of a key.

### Option: an SLH-DSA root

You can add a second root with SLH-DSA. The option is off by default.

- **The reason:** SLH-DSA needs hash functions only. ML-DSA rests on a lattice problem, so an SLH-DSA root does not depend on that assumption.
- **The limit:** Go, rustls, BoringSSL, and AWS-LC clients cannot verify an SLH-DSA signature today.

So the script uses a cross-signed issuing CA: one issuing CA key gets a certificate from the SLH-DSA root and a certificate from the ML-DSA root. Each client trusts the root that it can verify.

```
pki/pqtk-ca.sh init-root --dir slh-root --algorithm SLH-DSA-SHA2-128s --passfile slh-pass.txt
pki/pqtk-ca.sh sign-issuing --dir slh-root --csr ca.csr --out issuing-ca-slh.crt --passfile slh-pass.txt
pki/pqtk-ca.sh install-issuing --dir issuing \
  --cert issuing-ca.crt --root root-ca.crt \
  --cert issuing-ca-slh.crt --root slh-root-ca.crt
```

A server then sends three certificates: the leaf, the CA certificate from the SLH-DSA root, and the CA certificate from the ML-DSA root. The script sets that order. Each of the four images serves this chain (tested).

Which root a client trusts (tested 2026-12-05; the column "Cross-signed, both roots" of the table):

| Client | Give it | Result |
|---|---|---|
| OpenSSL 3.5 (curl, Python, Node.js) | `roots.crt` (both roots), or the SLH-DSA root | Pass. It verifies the path to the SLH-DSA root. |
| OpenSSL 3.5 | The ML-DSA root only | **Fail.** OpenSSL takes the first CA certificate of the list, and finds no trusted root for it. |
| rustls (`pqtk-probe`) | `roots.crt`, or the ML-DSA root | Pass. It verifies the path to the ML-DSA root. |
| Java with Bouncy Castle 1.87 | The ML-DSA root only | Pass, with the signature schemes property. With both roots the result changed from one CA to the next: 1 pass with 6 CAs. Do not give this client both roots. |
| Go 1.27.4, Java with default settings | — | Fail against nginx, as with every ML-DSA chain (see above). |

- **The parameter set:** `SLH-DSA-SHA2-128s` is the default of this option. It is security category 1, the lowest of FIPS 205. The reason for the default is size: its signature has 7,856 bytes.
  `SLH-DSA-SHA2-192s` and `SLH-DSA-SHA2-256s` are settings. With `SLH-DSA-SHA2-256s` the certificate message has more than 32,768 bytes, and a Bouncy Castle client refuses it.
- **The cost:** the server sends about 17 KB of CA certificates in each full handshake, in place of about 7 KB (see [Certificate chain sizes](pki-sizes.md)).
- **An OpenSSL client with the ML-DSA root only does not work.** Plan the trust files before you add the second root to a fleet that runs.

### Backends

| Backend | State |
|---|---|
| OpenSSL 3.5 command line: `pki/pqtk-ca.sh` | Ready. For learning, and for small teams. |
| An open source CA | Not started. step-ca has ML-DSA in its source and in no release (2026-12-04). |
| AWS Private CA, through a Terraform module | Not started. |

## Move from a classical PKI

During the move, a server must serve old clients and new clients.

| Option | Notes |
|---|---|
| Two certificates on one listener | The server selects by the signature algorithms that the client offers. Where the proxy supports it. |
| Two listeners, or two server names | Simple. More configuration. |

Each of the four images takes the second certificate with two settings:

```
PQTK_CERT=/certs/pq/tls.crt
PQTK_KEY=/certs/pq/tls.key
PQTK_SECOND_CERT=/certs/classical/tls.crt
PQTK_SECOND_KEY=/certs/classical/tls.key
```

One key must be ML-DSA and the other classical; the container stops if not. The order of the two has no meaning.
The self-test makes one handshake with ML-DSA algorithms only and one with classical algorithms only. The container stops unless each one gets its certificate.

Tested on 2026-12-05 with a classical (ECDSA P-384) and an ML-DSA-65 certificate:

| Image | A client with both kinds of algorithm gets | The log field `tls_cert_sig` |
|---|---|---|
| `pqtk-nginx` 1.31.10 | The ML-DSA chain | True for each connection. Absent for a resumed session. |
| `pqtk-haproxy` 3.3.19 | The classical chain | True for each connection. |
| `pqtk-envoy` 1.39.6 | The classical chain | Absent. Envoy cannot log which certificate a connection got. |
| `pqtk-caddy` 2.11.9 | The ML-DSA chain | Absent. Caddy cannot log which certificate a connection got. |

With each of the four, a client with classical algorithms only gets the classical chain, and a client with ML-DSA only gets the ML-DSA chain.
To see it from outside, use the probe: `pqtk-probe tls host:443 --signature-class pq`, and the same with `classical`. Read `cert_key_algorithm` in each result.

Know three limits. The container prints each one as a `limit:` line at startup.

- **A connection with the classical chain has a classical certificate.** It has no protection against a forged classical certificate. Use the two certificates for the move only.
- **HAProxy and Envoy give the classical chain to a client that offers both.** That client gets the ML-DSA chain only after it stops its classical offer, or after you remove the classical certificate. HAProxy has no setting for the order. So with these two, the log cannot tell you that a client is ready for ML-DSA.
- **With Caddy and Envoy you cannot measure the move from the log.** Use the probe from the client side, or a second listener with the ML-DSA certificate only.

If you write your own HAProxy config, do not use two `crt` entries. With them, a client that sends no server name gets the first certificate only. Use two `default-crt` entries, as the image does.

### The cutover plan

Each stage has a check and a rollback step. Do not start a stage before the check of the stage before it passes.
A test walks through this plan with `pqtk-nginx`, the reference CA, and three kinds of client (`tests/e2e/test_pki_cutover.py`).

| Stage | What you change | The check | The rollback |
|---|---|---|---|
| 1. Trust | Add the PQ root to every trust file. The files carry both roots. | Each client connects as before. | Remove the PQ root from the files. |
| 2. Two certificates | Set `PQTK_CERT` to the PQ certificate and `PQTK_SECOND_CERT` to the classical one. | Each client connects. The container prints `self-test PASS`. | Remove `PQTK_SECOND_CERT`, and set `PQTK_CERT` to the classical certificate. |
| 3. Measure | Nothing. Read the log, or run [the monitor](monitor.md). | The share of connections with a classical certificate goes to zero. | — |
| 4. PQ only | Remove `PQTK_SECOND_CERT`. | Each client connects. | Set `PQTK_SECOND_CERT` again. |
| 5. Trust | Remove the classical root from every trust file. | Each client connects. | Put the file with both roots back. |

What the test shows about the order:

- **Finish stage 1 before stage 2.** nginx gives the ML-DSA chain to a client that offers both kinds of algorithm. Such a client with the old trust file fails at stage 2 (tested). Caddy does the same as nginx. Behind HAProxy or Envoy the same client stays on the classical chain, so it does not fail there; it fails later, at stage 4.
- **Stage 4 breaks every client that cannot use ML-DSA.** In the test, a client with classical algorithms only fails, and a Go 1.27.4 client fails also (see the client results above). The rollback brings both back.
- **With Go 1.27.4 or default Java clients, stay at stage 2 or 3.** Stage 4 is not possible for them against nginx or HAProxy today.
- **The measure of stage 3 has limits.** With `pqtk-nginx`, a resumed session has no `tls_cert_sig` field. With `pqtk-haproxy`, a client that offers both kinds counts as classical. With `pqtk-caddy` and `pqtk-envoy`, the field is absent. Before stage 4, test your important clients against a listener with the PQ certificate only.

In the monitor, the report gives the share of connections per certificate class, and the metric is `pqtk_tls_cert_signatures_total`.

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
