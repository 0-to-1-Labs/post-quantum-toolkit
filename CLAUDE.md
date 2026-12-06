# Post Quantum Toolkit (PQTK)

The former name of this project was dark-knight, with the prefix `dk-`. Every name is now `pqtk-` or `PQTK_`.

Open source tools that help startups and enterprise teams move to post-quantum (PQ) cryptography fast.
The first target is TLS. SSH and private PKI follow.

## Status

The project is in the spec phase. No code exists yet.
The specs in `specs/` are the source of truth. Read `specs/README.md` first, then `specs/00-context.md`.

## Hard rules

1. **Write no cryptography.** Use upstream libraries only: OpenSSL 3.5+, AWS-LC, BoringSSL, rustls, Go `crypto/tls`.
2. **Fork nothing.** Build unmodified upstream source. If upstream lacks a feature, send a patch upstream.
3. **Prove every claim.** A config or image is "PQ" only when a test shows the negotiated group or algorithm.
4. **Verify facts before you write them.** PQ support changes each month. Use the `verify-upstream-fact` skill.
5. **Fail closed.** If a self-test cannot confirm PQ key exchange, the tool exits non-zero and says why.
6. **Make no security promise the tool cannot keep.** State the limits in each README. See "Known limits" in `specs/00-context.md`.
7. **Pin and sign.** Pin base images and dependencies by digest or lockfile. Sign release artifacts.

## Terms

Use one term for one meaning. `specs/00-context.md` has the full glossary.

- **hybrid group**: a TLS key exchange group that combines a classical and a PQ algorithm. Default: `X25519MLKEM768`.
- **classical**: RSA, finite-field Diffie-Hellman, and elliptic curve algorithms.
- **negotiated group**: the group a real handshake selected. This is the only proof of PQ key exchange.
- **profile**: a named policy. The profiles are `compat`, `pq-required`, and `cnsa`.

## Languages and tools

- **Rust** for binaries that run in production paths: the probe, the log monitor, the CI gate.
  - `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, `cargo deny check`.
- **Python 3.12+** for generators, orchestration, and test harnesses.
  - `uv` for environments, `ruff` for lint and format, `pytest` for tests, `mypy --strict` for types.
- **Containers**: build with Docker Buildx. Test with Docker Compose.
- **Ansible** for host changes. Test roles with the pytest harness, against systemd containers (user decision, 2026-12-05).
- **Helm** for Kubernetes. Test with `kind`.

## Repository layout (target)

```
specs/                 Specs. One file per solution.
crates/                Rust workspace (probe, monitor, gate).
python/                Python packages (generator, harness, checker).
images/                Container build files, one directory per proxy.
pki/                   The reference CA script (spec 08).
ansible/               Roles and playbooks.
charts/                Helm charts.
docs/                  User guides.
.claude/skills/        Project skills.
```

## Skills

- `verify-upstream-fact`: confirm a version or default-behavior claim against a primary source.
- `verify-pq-handshake`: prove the negotiated TLS group or SSH key exchange on a live endpoint.
- `write-spec`: the spec template and the rules for a spec change.
- `crypto-change-review`: the checklist for a change that touches TLS, SSH, keys, or certificates.

## Workflow

1. A change starts from a requirement ID in a spec (example: `IMG-R4`).
2. If the spec is wrong or incomplete, change the spec first. Use the `write-spec` skill.
3. Write the test before the code. For TLS and SSH work, the test asserts the negotiated algorithm.
4. Run `crypto-change-review` before you call a crypto-related change done.
5. Commit or push only when the user asks.

## Deliverables

Write every report, diagram, and document to a local file in this repository.
Do not publish to a hosted link.

## Upstream first

The user contributes fixes upstream. When you find a gap in nginx, HAProxy, Caddy, Envoy, OpenSSH, pqcscan,
or another upstream project, record it in `specs/upstream-gaps.md` with a link and a proposed patch outline.
