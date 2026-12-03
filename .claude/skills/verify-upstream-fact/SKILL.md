---
name: verify-upstream-fact
description: Confirm a claim about post-quantum support in a product or standard against a primary source before it enters a spec, a data file, a doc, or code. Use this whenever you are about to write a version number, a default behavior, a config directive, an algorithm name, an RFC number, or a release date for nginx, HAProxy, Caddy, Envoy, Istio, Traefik, OpenSSL, AWS-LC, BoringSSL, rustls, Go, Python, OpenSSH, a CA, a cloud load balancer, or a client library. Also use it when a fact in specs/00-context.md has confidence S or U and the current task depends on it.
---

# Verify an upstream fact

PQ support changes each month. Training knowledge and blog posts are often wrong or old.
A wrong fact in this project produces a config that gives false assurance. Verify first.

## Steps

1. **State the claim as one testable sentence.**
   Example: "nginx 1.29 built with OpenSSL 3.5 negotiates X25519MLKEM768 with no `ssl_ecdh_curve` directive."

2. **Find a primary source.** In order of preference:
   1. A test you run (see step 3). This is the strongest evidence.
   2. The project's release notes, changelog, or source code at a tagged version.
   3. The project's official documentation for that version.
   4. The standard itself (RFC, FIPS) on the publisher's site.

   A vendor blog, a news article, or a third-party guide is a secondary source. Use it to find the primary source, not as proof.

3. **Test it when a test is possible.** Start the exact version in a container. Use the `verify-pq-handshake` skill to read the negotiated algorithm. Record the image digest and the command.

4. **Record the result** where the fact lives:
   - In `specs/00-context.md`: set confidence to `P` and add the source.
   - In `support.toml` (spec 02): set `source`, `verified` (today's date), and `confidence = "primary"` or `"tested"`.
   - In a doc: add the source link and the date.

5. **If you cannot verify the claim,** do not write it as fact. Write it with the label "not verified" and add it to the "Facts to verify" list of the spec. Tell the user.

## Rules

- A date goes with every fact. Use the absolute date.
- When two sources conflict, say so and test.
- Some government sites refuse automated clients (HTTP 403). Do not work around the block. Ask the user to download the file.
- Do not put the user's name, email, or project details in a request to an outside service.

## Confidence levels

| Level | Meaning |
|---|---|
| `tested` | You ran the exact version and saw the result. |
| `primary` (`P`) | Read in release notes, official docs, source, or the standard. |
| `secondary` (`S`) | Read in a vendor post, article, or third-party guide only. |
| `unverified` (`U`) | No source found, or sources conflict. |

Only `tested` and `primary` facts can drive a default in shipped code or config.
