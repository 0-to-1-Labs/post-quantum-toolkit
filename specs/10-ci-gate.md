# 10 — CI gate

Prefix: `GTE`. Language: Rust. Phase: 3. Depends on: spec 02 (rules data), spec 11.

## Problem

A team fixes its TLS settings once, and then a later change removes the fix: a new service, a copied config, a base image downgrade.
NSA action 5 says to lock each product to the approved profile. A check in CI is the cheapest lock.

## Users

- A platform or security team that sets policy for many repositories.
- A startup that wants one line in its pipeline.

## Goals

- Fail a build when a config, manifest, or image moves away from the chosen profile.
- Give a precise message: file, line, rule, and fix.
- Run fast with no network access for static checks.

## Non-goals

- A source code scanner for cryptographic API calls. Existing tools (for example, the CBOM tools in `00-context.md`) do that.
- A replacement for the runtime checks in specs 01 and 06.

## Existing work

- qryx offers CBOM drift gates in CI. PQC Posture Scanner scans source code. A dev.to post describes a PQ readiness gate.
- Checkov, tfsec, Trivy, and kube-linter check infrastructure config, with few PQ rules.
- **First task:** check whether rules for Checkov or Trivy can deliver most of this spec. If so, contribute rules there and keep this tool thin.

## Design

### Two check types

**Static checks** read files in the repository:

| Target | Example rule |
|---|---|
| nginx, HAProxy, Caddy, Apache config | The group list matches the profile. TLS 1.0 and 1.1 are off. |
| Envoy, Istio, Gateway API, Traefik YAML | A TLS listener sets the profile's groups and minimum version. |
| `sshd_config`, `ssh_config` | `KexAlgorithms` prefers a hybrid algorithm. No removal of hybrid defaults. |
| Dockerfile and image references | The base image links a PQ-capable TLS library (from a data table). |
| Terraform | Cloud load balancer TLS policy is a PQ-capable policy, where the provider has one. |
| Helm values for `pqtk-sidecar` | `profile` is not weaker than policy. |

**Live checks** run `pqtk-probe check` against an endpoint: a preview environment, a staging URL, or a container the pipeline just built.

### Policy file

```toml
# .pqtk-gate.toml
profile = "pq-required"
fail_on = ["error"]

[[allow]]
rule = "tls-classical-fallback"
path = "legacy/partner-gateway.conf"
reason = "Partner X client, removal tracked in TICKET-123"
expires = "2027-03-01"
```

An exception needs a reason and an expiry date. An expired exception becomes an error.

### Output

- Human text with file and line.
- SARIF, for code scanning views in GitHub and GitLab.
- JSON.
- Exit code `0` pass, `1` findings at or above `fail_on`, `2` tool error.

### Delivery

A GitHub Action, a GitLab CI template, a pre-commit hook, and a container image.

## Requirements

- **GTE-R1** Static checks cover the six target types in the table.
- **GTE-R2** Each finding states file, line, rule ID, the reason, and the fix.
- **GTE-R3** Rules read the profiles from `profiles.toml` and the support data from spec 02. No duplicate rule data.
- **GTE-R4** The policy file supports exceptions with a required reason and expiry date.
- **GTE-R5** An expired exception produces an error.
- **GTE-R6** The gate outputs SARIF 2.1.0.
- **GTE-R7** Static checks run with no network access.
- **GTE-R8** Static checks finish in under 5 seconds on a repository with 1,000 config files.
- **GTE-R9** Live checks call `pqtk-probe` and apply the same profile logic.
- **GTE-R10** The gate ships as a GitHub Action, a GitLab template, a pre-commit hook, and a container.
- **GTE-R11** A `--baseline` mode records current findings so a team can block new findings first.
- **GTE-R12** Each rule has a documentation page with a bad example and a good example.
- **GTE-R13** Parsers tolerate templated config (Jinja, Helm). A file the gate cannot parse yields a warning, not a silent pass.
- **GTE-R14** A diff mode checks only changed files in a pull request.

## Security requirements

- The gate treats repository content as untrusted input. Parsers are fuzzed.
- The gate executes nothing from the repository.
- The GitHub Action pins its own dependencies by digest and requests the least permissions.

## Validation

- A fixture repository per rule with a passing and a failing case.
- A test that every rule's "good example" also passes `pqtk-probe check` when loaded into a real server (shared with spec 02 CI).
- Fuzz targets per parser.
- A timing test for GTE-R8.

## Upstream plan

- Contribute PQ rules to Checkov, Trivy, or kube-linter where their rule model fits.
- Offer the SARIF rule metadata to qryx and similar tools.

## Open questions

1. Build a new tool, or ship rule packs for Checkov and Trivy? See "Existing work".
2. How should the gate handle config that is rendered at deploy time and not present in the repository?
3. Should the image check inspect the image contents (find the linked TLS library) or rely on a data table?
4. Which Terraform providers expose a PQ TLS policy today?

## Facts to verify

See `00-context.md` section 10, items 1, 11. Also verify the feature sets of qryx, Checkov, and Trivy.
