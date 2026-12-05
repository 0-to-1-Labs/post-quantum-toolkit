# 10. Outside this project

The toolkit covers TLS, SSH, VPN pre-shared keys, and private PKI. Other things use cryptography also.
This page gives one short paragraph for each, with a primary source. It recommends no tool.

For VPN keys, see [VPN pre-shared keys](../vpn-psk.md).

## Encrypted email (OpenPGP, S/MIME)

An encrypted email is the clearest case of "record now, decrypt later": the message is stored, often for years.
OpenPGP has a standard for post-quantum algorithms since June 2026: RFC 9980. It adds combined algorithms, for example ML-KEM-768 with X25519 for encryption and ML-DSA-65 with Ed25519 for signatures.
Your mail software must support it before you can use it. Ask the maker.
Source: [RFC 9980, Post-Quantum Cryptography in OpenPGP](https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/), verified 2026-12-03.

<!-- TODO: add a primary source for the post-quantum status of S/MIME. None is verified. -->

## Messaging applications

Two large messaging systems published post-quantum upgrades for their key agreement:

- Signal announced PQXDH on 2023-09-19. It combines X25519 with a post-quantum algorithm, so an attacker must break both.
  Source: [Signal, "Quantum Resistance and the Signal Protocol"](https://signal.org/blog/pqxdh/), verified 2026-12-03.
- Apple announced PQ3 for iMessage on 2024-02-21. It uses post-quantum keys for the first key agreement and for later rekeying. Apple says that iMessage "continues to rely on classical cryptographic algorithms to authenticate the sender."
  Source: [Apple, "iMessage with PQ3"](https://security.apple.com/blog/imessage-pq3/), verified 2026-12-03.

Both protect recorded messages. For another application, read the maker's own security documentation.

## Software and firmware signing

A signature on software proves who made it. If a signature algorithm fails, an attacker can sign a false update.
NIST recommends two stateful hash-based signature schemes, LMS and XMSS, in SP 800-208 (October 2020).
The NSA advisory lists LMS and XMSS for firmware and software signing in CNSA 2.0, and ML-DSA-87 for signatures in general.
These schemes need careful key handling. This is work for the people who own your release process.
Sources: [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final), verified 2026-12-03; [NSA advisory, PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), appendix, read 2026-12-03.

## Disk and backup encryption

Disk and backup encryption uses symmetric algorithms such as AES. The NSA suites keep AES-256, in CNSA 1.0 and in CNSA 2.0.
Source: [NSA advisory, PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), appendix, read 2026-12-03.

**Inference:** the weak point is not the disk cipher. It is the place where a public-key algorithm protects or moves the disk key: a key server, a recovery key that is sent over a network, a backup that is encrypted to a public key.
Ask your vendor how the key is protected, and which algorithm the product uses.

## Cryptocurrency

A cryptocurrency uses signatures to prove who owns funds. The choice of algorithm belongs to each network, not to you.
This guide has no verified primary source for a network's plan, so it makes no statement about one.
Read the official documentation of the network and of your wallet or exchange.

<!-- TODO: add primary sources per network, or keep this paragraph without claims. -->

## Where to read more

- [NIST post-quantum cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography): the standards and the migration guidance. Verified 2026-12-03.
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final): final since October 2026. Verified 2026-12-03.
- [CISA post-quantum cryptography initiative](https://www.cisa.gov/quantum): guidance for organizations. Verified 2026-12-03.

Back to [the guide index](README.md).
