# Certificates and the `weak` limit

The proxy images and `pqtk-probe` give each server certificate a strength.
This page says what the strength means and what you can do.

## What the strength means

| Strength | Certificate |
|---|---|
| `pq` | The key and the signature are ML-DSA or SLH-DSA. |
| `interim` | RSA with 3072 bits or more, or ECDSA P-384 or P-521. The signature uses SHA-384 or SHA-512. |
| `weak` | Everything else. Examples: RSA 2048, ECDSA P-256, a signature with SHA-256. |

The strength is the weaker of two parts: the key of the certificate, and the signature that the CA put on it.
A certificate with an RSA 4096 key and a SHA-256 signature is `weak`.

The rule for `interim` comes from the CNSA 1.0 table in the NSA advisory (see `specs/00-context.md`, sections 1.2 and 1.3).
The thresholds are in `profiles.toml`, in the `[cert_strength]` table.

## What the limit line means

An image prints this line when its certificate is `weak`:

```
pqtk-nginx: limit: the certificate is weak (key: RSA, 2048 bits; signature: sha256WithRSAEncryption). See docs/certificates.md.
```

The container still starts. A `weak` certificate does not stop it, because most public certificates are `weak` today.

Know what this line does and does not say:

- The key exchange of the connection is a different thing. A hybrid group protects the session data against "harvest now, decrypt later". The certificate does not change that.
- The certificate protects the identity of the server. An attacker with a large quantum computer can forge a classical certificate at the time of the attack. Recorded traffic does not help that attacker.
- So a `weak` certificate is a smaller risk today than a classical key exchange. It is still a limit, and the image names it.

## What you can do

1. **Ask your CA for a stronger certificate.** ECDSA P-384 with a SHA-384 signature gives `interim`. Many public CAs issue it on request.
2. **Check the result.** Run `pqtk-probe tls <host:port>`; it prints `cert_strength`.
3. **Make it a rule, when you are ready.** `pqtk-probe check <host:port> --profile <name> --require-cert interim` fails for a `weak` certificate.

A public CA cannot issue an ML-DSA certificate today (see `specs/00-context.md`, section 4.6).
`pq` is possible only with a private CA, and only for clients that support ML-DSA.
