# Certificates and the `weak` limit

The proxy images and `pqtk-probe` give each server certificate a strength.
This page says what the strength means and what you can do.

## What the strength means

| Strength | Certificate |
|---|---|
| `pq` | The key and the signature are ML-DSA or SLH-DSA. |
| `classical` | A classical certificate with a current key size and hash: RSA with 3072 bits or more, or ECDSA P-384 or P-521. The signature uses SHA-384 or SHA-512. |
| `weak` | A classical key or hash that is weak against the attacks of today. Examples: RSA 2048, ECDSA P-256, a signature with SHA-256. |

The strength is the weaker of two parts: the key of the certificate, and the signature that the CA put on it.
A certificate with an RSA 4096 key and a SHA-256 signature is `weak`.

**`classical` is a compatibility class, not a safe state.** `classical` and `weak` are both classical certificates.
An attacker who can attack the signature algorithm forges a `classical` certificate as well as a `weak` one. The size of the key does not change that.

The rule for `classical` comes from the CNSA 1.0 table in the NSA advisory (see `specs/00-context.md`, sections 1.2 and 1.3).
The thresholds are in `profiles.toml`, in the `[cert_strength]` table.

## What the limit line means

An image prints this line when its certificate is `weak`:

```
pqtk-nginx: limit: the certificate is weak (key: RSA, 2048 bits; signature: sha256WithRSAEncryption). See docs/certificates.md.
```

The container still starts. A `weak` certificate does not stop it, because most public certificates are `weak` today.

Know what this line does and does not say:

- The key exchange of the connection is a different thing. A hybrid group protects the session data against "harvest now, decrypt later". The certificate does not change that.
- The certificate protects the identity of the server. An attacker who can attack the signature algorithm can forge a classical certificate and intercept the connection live. PQ key exchange does not stop that attacker.
- So a classical certificate is the weakest part of a PQ connection. A `weak` certificate is also weak against the attacks of today, and the image names it.

## What you can do

1. **Ask your CA for a certificate with a current key size and hash.** ECDSA P-384 with a SHA-384 signature gives `classical`. Many public CAs issue it on request. This is a compatibility choice. It removes the `weak` finding; it does not make the certificate safe.
2. **Check the result.** Run `pqtk-probe tls <host:port>`; it prints `cert_strength`.
3. **Make it a rule, when you are ready.** `pqtk-probe check <host:port> --profile <name> --require-cert classical` fails for a `weak` certificate.

A public CA cannot issue an ML-DSA certificate today (see `specs/00-context.md`, section 4.6). The public web has no fix for this, and no setting changes it.
`pq` is possible only with a private CA, and only for clients that support ML-DSA. See [Private PKI](private-pki.md).
