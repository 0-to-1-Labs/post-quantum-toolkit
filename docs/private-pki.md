# Private PKI with ML-DSA

PQ key exchange does not protect authentication. On the public web, certificates stay classical until public CAs can issue PQ certificates.
Inside your organization the situation is different: you control the CA, the servers, and the clients.
Internal mTLS can move to ML-DSA certificates now.

This part of the toolkit is a reference private PKI that issues ML-DSA certificates. It is built from software that exists; the toolkit has no CA implementation of its own.

<!-- TODO: this page follows specs/08-private-pki-mldsa.md, whose scope depends on the Part 1 compatibility result. Confirm each section against the final implementation. -->

## First: what accepts an ML-DSA certificate?

An ML-DSA certificate helps only if your servers and clients accept it. The project publishes a compatibility table: which servers, clients, and languages complete a handshake with an ML-DSA certificate chain, with versions and test dates.

<!-- TODO: link the ML-DSA compatibility table when it exists (PKI-R2). -->

`pqtk-probe` reports the signature algorithm of each certificate in the chain, and its class. It completes a handshake with an ML-DSA certificate.

## The reference CA

A two-level hierarchy:

```mermaid
flowchart TD
    root["Root CA<br/>offline, ML-DSA-87"] --> issuing["Issuing CA<br/>online, ML-DSA-65 by default"]
    issuing --> leaf1["Leaf certificate<br/>7 days or less"]
    issuing --> leaf2["Leaf certificate<br/>7 days or less"]
```

- **Root CA:** offline. Its private key never exists on a networked machine. The docs describe the key ceremony.
- **Issuing CA:** online. It issues short-lived leaf certificates, with automated renewal.
- **Revocation:** short lifetimes first. A CRL or OCSP where you need one.

The parameter sets are settings. A `cnsa` option uses ML-DSA-87 at every level.

### Backends

| Backend | For |
|---|---|
| OpenSSL 3.5 command line | Learning, and small teams. A scripted setup creates the hierarchy. |
| An open source CA | A team that runs its own CA service. |
| AWS Private CA, through a Terraform module | A team that prefers a managed CA. |

<!-- TODO: name the open source CA when its ML-DSA support is verified (step-ca: not confirmed). -->

The OpenSSL backend is a reference. Production use needs key protection that fits your organization.

## Move from a classical PKI

During the move, a server must serve old clients and new clients.

| Option | Notes |
|---|---|
| Two certificates on one listener | The server selects by the signature algorithms that the client offers. Where the proxy supports it. |
| Two listeners, or two server names | Simple. More configuration. |

<!-- TODO: add which proxy images can serve a classical and an ML-DSA certificate on one listener (PKI-R6). -->

The cutover plan, with a rollback step at each stage:

1. Add the new ML-DSA root to every trust bundle. The bundles carry both roots.
2. Issue both certificates.
3. Measure with [the monitor](monitor.md): its report gives the share of connections per certificate class.
4. When no client needs the classical chain, remove the classical root.

## Kubernetes

<!-- TODO: add the cert-manager `Issuer` example, or the external issuer, when cert-manager ML-DSA support is verified. -->

Certificates reach a workload through a `Secret`. See [Kubernetes](kubernetes.md).

## Where ML-DSA is not possible

Use the interim choice from the NSA advisory: RSA 3072 or P-384 for roots. `pqtk-probe` reports such a certificate as `interim`.
See [Certificates](certificates.md).

## Limits

- **Private PKI only.** A public CA cannot issue an ML-DSA certificate for a website today.
- An ML-DSA signature is larger than a classical one. The handshake grows, and that can affect latency and old network devices. The docs record the handshake size for each parameter set.
- Hardware security modules are not integrated. The docs describe the interface.
- Code signing and firmware signing are not covered.
- The scripts never print a private key, and they set restrictive file permissions.
