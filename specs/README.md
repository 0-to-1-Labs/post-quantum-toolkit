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
- VPN protocols other than the pre-shared key setting in spec 12.

## Related files

- `upstream-gaps.md`: create this file when you find the first upstream gap. One entry per gap.
