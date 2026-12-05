# Certificate chain sizes and handshake rates

Plan task P1.8 (PKI-R11). `tools/pki_sizes.py` wrote this file on 2026-12-05 (UTC). It is a measurement, not a pass/fail test.

Each chain has a root, an issuing CA, and a leaf. A server sends the leaf certificate and the issuing CA certificate, and it signs the handshake with the leaf key.

| Chain (root / issuing CA / leaf) | Leaf certificate | Issuing CA certificate | Handshake signature | Sum | Full handshakes per second |
|---|---|---|---|---|---|
| ECDSA P-384 / ECDSA P-384 / ECDSA P-384 | 476 bytes | 474 bytes | 103 bytes | 1,053 bytes | 712 |
| ML-DSA-87 / ML-DSA-65 / ML-DSA-44 | 4,895 bytes | 6,856 bytes | 2,420 bytes | 14,171 bytes (13.5 times the classical chain) | 1075 |
| ML-DSA-87 / ML-DSA-65 / ML-DSA-65 | 5,535 bytes | 6,856 bytes | 3,309 bytes | 15,700 bytes (14.9 times the classical chain) | 901 |
| ML-DSA-87 / ML-DSA-87 / ML-DSA-87 | 7,493 bytes | 7,496 bytes | 4,627 bytes | 19,616 bytes (18.6 times the classical chain) | 800 |
| SLH-DSA-SHA2-128s / ML-DSA-65 / ML-DSA-65 | 5,535 bytes | 10,085 bytes | 3,309 bytes | 18,929 bytes (18.0 times the classical chain) | 839 |
| SLH-DSA-SHA2-256s / ML-DSA-65 / ML-DSA-65 | 5,535 bytes | 32,021 bytes | 3,309 bytes | 40,865 bytes (38.8 times the classical chain) | 867 |

## How to read it

- **The sum is what the certificate part adds to each full handshake.** A resumed session sends no certificate.
- **The signature of the root is in the issuing CA certificate.** That is why an SLH-DSA root makes that certificate large: an `SLH-DSA-SHA2-256s` signature has 29,792 bytes, and an `SLH-DSA-SHA2-128s` signature has 7,856 bytes (FIPS 205, table 2).
- **A large certificate message can fail.** Bouncy Castle refuses a handshake message of more than 32,768 bytes by default (tested, `clients/java-bc-schemes`). Old network devices can drop a long handshake.
- **The handshake signature sizes** for ML-DSA come from FIPS 204, table 2. The classical value is the usual size of an ECDSA P-384 signature.

## Limits of the rate

- The rate is from `openssl s_time -new` for 5 seconds, with one client, on one machine. Client and server share the host.
- The server is `openssl s_server`, not a proxy. The numbers compare the chains with each other. They are not a capacity plan.
- The key exchange is the default of OpenSSL 3.5 (`X25519MLKEM768`) in each row.
- The numbers change from run to run. A difference of a few percent means nothing.
- Not measured: a real network path, with packet loss or a small MTU.

## How to repeat it

```
uv run python tools/pki_sizes.py --seconds 5
```
