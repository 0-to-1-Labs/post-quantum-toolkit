# Specs index

Read `00-context.md` first. Every spec depends on it.

| ID | Spec | Prefix | Language | Depends on | Phase |
|---|---|---|---|---|---|
| 00 | [Shared context](00-context.md) | — | — | — | — |
| 11 | [Shared probe library and CLI](11-shared-probe.md) | PRB | Rust | — | 1 |
| 01 | [Verified PQ proxy images](01-pq-proxy-images.md) | IMG | Docker, Rust | 11 | 1 |
| 02 | [Config generator](02-config-generator.md) | GEN | Python | — | 1 |
| 06 | [Classical-fallback monitor](06-fallback-monitor.md) | MON | Rust | 01 (log format) | 1 |
| 07 | [SSH hardening and key rotation](07-ssh-hardening.md) | SSH | Ansible, Python | 11 | 2 (first) |
| 05 | [Client compatibility harness](05-client-compat-harness.md) | CMP | Python | 01, 11 | 2 |
| 12 | [VPN pre-shared keys](12-vpn-psk.md) | VPN | Python, Ansible | 02 (data model) | 2 |
| 03 | [Distro remediation](03-distro-remediation.md) | DST | Ansible | 02, 11 | 2 |
| 04 | [Kubernetes delivery](04-kubernetes.md) | K8S | Helm | 01, 02 | 2 |
| 10 | [CI gate](10-ci-gate.md) | GTE | Rust | 02 (rules), 11 | 3 |
| 09 | [Plain-language guide and checker](09-guide-and-checker.md) | GDE | Python, docs | 11 | 3 |
| 08 | [Private PKI with ML-DSA](08-private-pki-mldsa.md) | PKI | Python, Rust | 01, 05, 11 | 3 (Part 1 in Phase 2) |

## Phases

- **Phase 1** gives a user a working answer to three questions: how do I get PQ TLS, how do I configure it, how do I know it works.
- **Phase 2** widens the reach: SSH first, then client compatibility data, VPN keys, old distros, and Kubernetes.
- **Phase 3** covers authentication and policy: private PKI, CI enforcement, and guidance for non-experts.

## Order of the remaining work (user decision, 2026-12-04)

Reason: under `00-context.md` section 1.6, forged authentication is a near-term threat. Spec 08 is the only spec that fixes authentication, so it moves ahead of the remaining Phase 2 and Phase 3 work. This order replaces the Phase column of the table above for the specs after Phase 1. The user approved it on 2026-12-04. A full plan for spec 08, with its fact list, comes before its build.

| Order | Work | Was |
|---|---|---|
| 1 | Spec 08, Part 1: ML-DSA and SLH-DSA compatibility research. It includes the smallest part of the spec 05 harness that it needs: start a client, record the handshake result. | Phase 2, third |
| 2 | Spec 08, Parts 2 and 3: the reference CA (with an SLH-DSA root as an option) and the dual-chain transition. | Phase 3, last |
| 3 | Spec 07: SSH hardening. Key exchange first. Host keys and user keys are signatures also: spec 07 names the PQ key type of OpenSSH and its status. | Phase 2, first |
| 4 | Spec 05: the rest of the client compatibility harness. | Phase 2, second |
| 5 | Spec 12: VPN pre-shared keys. | Phase 2, fourth |
| 6 | Spec 03, then spec 04. Spec 08, Part 4 (Kubernetes) follows spec 04. | Phase 2, fifth and sixth |
| 7 | Spec 09: guide and checker. Page 10 gets the entries for JWT, DNSSEC, and software signing. | Phase 3, second |
| 8 | Spec 10: CI gate. | Phase 3, first |

The user did not take the option to write guide pages 5 and 10 early; they stay with spec 09.

## License

The project license is Apache-2.0 (user decision, 2026-12-03).

## Spec format

Each spec has the same sections. The `write-spec` skill holds the template.
Each requirement has an ID (`IMG-R1`). Plans, tests, and commits refer to these IDs.

## What is out of scope for the whole project

- A general cryptographic inventory scanner. At least six open source scanners exist. See `00-context.md`, "Existing tools".
- A fork of a proxy or a TLS library.
- New cryptographic code.
- Email, messaging, DNSSEC, JWT, disk encryption, software signing, and cryptocurrency. These can become later specs. Spec 09 points to outside sources for them.
  JWT, DNSSEC, and software signing rest on classical signatures, so they have more weight since 2026-12-04. They stay out of scope for the tools. The guide gives each one a "what to do now" entry (GDE-R15).
- VPN protocols other than the pre-shared key setting in spec 12.

## Related files

- `upstream-gaps.md`: create this file when you find the first upstream gap. One entry per gap.
