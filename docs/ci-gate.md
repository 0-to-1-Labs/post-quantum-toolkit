# The CI gate: `pqtk-gate`

A team fixes its TLS settings once. Then a later change removes the fix: a new service, a copied config, a base image downgrade.
`pqtk-gate` fails a build when a config, a manifest, or an image moves away from your profile.

<!-- TODO: confirm the command name `pqtk-gate`. The spec names the policy file `.pqtk-gate.toml` and gives no command line. -->

## Two types of check

### Static checks

Static checks read the files in the repository. They need no network.

| Target | Example rule |
|---|---|
| nginx, HAProxy, Caddy, Apache httpd config | The group list matches the profile. TLS 1.0 and 1.1 are off. |
| Envoy, Istio, Gateway API, Traefik YAML | A TLS listener sets the groups and the minimum version of the profile. |
| `sshd_config`, `ssh_config` | `KexAlgorithms` prefers a hybrid algorithm. No line removes the hybrid defaults. |
| Dockerfile and image references | The base image links a PQ-capable TLS library. |
| Terraform | The TLS policy of a cloud load balancer is PQ-capable, where the provider has one. |
| Helm values for `pqtk-sidecar` | `profile` is not weaker than the policy. |

The rules read `profiles.toml` and the support data of [the config generator](config-generator.md). No rule has its own copy of the data.

### Live checks

A live check runs `pqtk-probe check` against an endpoint: a preview environment, a staging URL, or a container that the pipeline just built.

**A static check reads a file. Only a live check is proof.** Use both.

## The policy file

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

The exception in the example permits a classical fallback in one file. The connections of that fallback are not protected.
An exception needs a reason and an expiry date. An expired exception becomes an error.
So an exception cannot stay in the file with no owner.

## Findings

Each finding states the file, the line, the rule ID, the reason, and the fix.
Each rule has a documentation page with a bad example and a good example.

| Output | For |
|---|---|
| Text with file and line | A person |
| SARIF 2.1.0 | The code scanning views of GitHub and GitLab |
| JSON | Other tools |

| Exit code | Meaning |
|---|---|
| `0` | Pass |
| `1` | Findings at or above `fail_on` |
| `2` | Tool error |

## Start on a repository with old findings

- **Baseline mode** (`--baseline`) records the current findings. The gate then blocks new findings only.
- **Diff mode** checks only the files that a pull request changed.

## Templated config

The parsers tolerate templated config (Jinja, Helm). A file that the gate cannot parse gives a warning. It is never a silent pass.

## Where it runs

The gate ships as a GitHub Action, a GitLab CI template, a pre-commit hook, and a container image.

<!-- TODO: add one pipeline example for each delivery form when they exist. -->

## Limits

- The gate does not scan source code for cryptographic API calls.
- A static check cannot see config that is rendered at deploy time and is not in the repository. Use a live check for that.
- The gate does not replace the startup self-test of the images or [the monitor](monitor.md). It keeps a known-good config from regression.
- The gate executes nothing from the repository. It treats the repository content as untrusted input.
