# The checker: `pqtk-check`

`pqtk-check` checks a domain and explains the result in plain words.
It is for people who are not cryptographers: a founder, an IT manager, an engineer who must explain the work to management.

It wraps [`pqtk-probe`](probe.md). Use the probe when you want every field and an exit code for CI. Use the checker when you want a verdict.

## Check a domain

```
pqtk-check example.com
```

```
example.com:443  TLS 1.3
  Key exchange:  X25519MLKEM768 (hybrid)      GOOD: recorded traffic stays protected
  Old clients:   accepted (secp384r1)         ACTION: these connections have no protection against an attack on classical key exchange
  Certificate:   ECDSA P-384 (classical)      EXPECTED: no public CA issues PQ certificates yet; the certificate is the weakest part of this connection
  Next step:     see docs/guide/04-first-month.md
```

<!-- TODO: replace this with real output. The example is from specs/09-guide-and-checker.md (the text of 2026-12-04). -->

Each verdict line has a status, a reason of one sentence, and a pointer into the guide.

| Option | Meaning |
|---|---|
| `--ports 443,22` | The ports to check. Port 22 gives the SSH key exchange status. |
| `--json` | The probe result, plus the verdict fields. |

The checker also takes a file of hosts and prints a summary table.

## The statuses

| Status | Meaning |
|---|---|
| `GOOD` | This part has PQ protection. |
| `NOTE` | A fact that you must know. |
| `EXPECTED` | Not PQ, and you cannot change it today. Example: a `classical` certificate from a public CA. |
| `ACTION` | You can change this now. Examples: the server accepts classical clients; the certificate is `weak`. |
| `UNKNOWN` | The checker could not get a result. |

Four rules keep the verdict honest:

- Classical acceptance gets `ACTION`. The reason: these connections have no protection against an attack on classical key exchange.
- The checker never calls a classical certificate on a public site a failure. It gets `EXPECTED`. The reason: no public CA issues PQ certificates, and the certificate is the weakest part of the connection.
- A `weak` certificate gets `ACTION`, never `EXPECTED`. The key or the hash is weak against the attacks of today. The action is a certificate with a current key size and hash. That certificate is still classical; the checker does not call it safe. See [Certificates](certificates.md).
- No verdict says that a classical connection or a classical certificate is protected until a future event.

## What it reports

For a TLS endpoint: the key exchange, whether the server accepts classical clients, the cipher suite, and the certificate strength.
For an SSH endpoint: the key exchange status.

## The guide

The checker points into [the plain-language guide](guide/README.md). The guide has ten short pages:

1. [What changed and what did not](guide/01-what-changed.md)
2. [Are you affected?](guide/02-are-you-affected.md)
3. [The first hour](guide/03-first-hour.md)
4. [The first month](guide/04-first-month.md)
5. [What you cannot fix yet](guide/05-cannot-fix-yet.md)
6. [Questions to ask your vendors](guide/06-vendor-questions.md)
7. [How to explain this to management](guide/07-management.md)
8. [Cloud quick references](guide/08-cloud.md)
9. [Rotate what was exposed](guide/09-rotate.md)
10. [Outside this project](guide/10-outside.md)

Each fact in the guide has a source and a date. Each instruction ends with a check.

## Install

<!-- TODO: add the install commands when the package is published. The spec names `pipx install`, `uvx`, and a container image. -->

## Limits

- The checker contacts only the hosts that you name. It sends no telemetry.
- It checks the endpoint that it reaches. A CDN or load balancer in front of your server is what it sees.
- It is not an inventory and not a compliance report.
- A `GOOD` line is about one part of one connection. It does not mean that a system is "quantum safe".
