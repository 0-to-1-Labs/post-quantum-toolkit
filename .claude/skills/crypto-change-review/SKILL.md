---
name: crypto-change-review
description: Review a change that touches cryptographic behavior before it is called done. Use this for any change to a TLS or SSH config or template, a group or cipher list, profiles.toml, support.toml, a container build that sets or builds a TLS library, certificate or key handling, the probe's handshake logic, a self-test, or user-facing text that makes a security claim. People will run this project's output in front of production traffic, so a small mistake here becomes false assurance for many users.
---

# Crypto change review

Work through each section. Report every "no" to the user with the file and line. Do not approve a change with an open "no".

## 1. No new cryptography

- Does the change use only upstream libraries for cryptographic operations?
- Does it avoid a patch to a proxy or a TLS library?
- Does it avoid hand-built protocol messages, except the read-only SSH `KEXINIT` parse in the probe?

## 2. Policy

- Do group lists come from `profiles.toml`, with no hard-coded list elsewhere?
- Is TLS 1.0 and 1.1 off in every path?
- Does `pq-required` contain zero classical groups?
- Does `compat` keep its fallback list as a setting, and does the default exclude standalone `X25519` and `secp256r1`? (See `specs/00-context.md` section 1.4.)
- Does the change keep hybrid groups first in every preference order?

## 3. Proof

- Is there a test that asserts the negotiated group or algorithm on a real handshake? Use the `verify-pq-handshake` skill.
- Is there a negative test: a classical-only client fails under `pq-required`?
- Does the self-test still fail closed? Break the config on purpose and confirm a non-zero exit.
- Does the access log still record the negotiated group?

## 4. Facts

- Is every version, default, and directive in the change verified at `tested` or `primary` level? Use the `verify-upstream-fact` skill.
- Does each new data entry carry a source and a date?

## 5. Keys and secrets

- Does the change avoid any copy, print, log, or transmission of a private key?
- Are key file permissions restrictive?
- Are test keys generated per run and absent from the repository?

## 6. Supply chain

- Are base images pinned by digest and source archives verified?
- Are new dependencies needed, maintained, and passed by `cargo deny` or the Python audit?
- Do release artifacts stay signed, with SBOM and provenance?

## 7. Failure and rollback

- If the change runs on a user's host, can it lock the user out or drop traffic? Is there an automatic rollback, and is it tested?
- Does a failure print a reason the user can act on?

## 8. Claims

- Does user-facing text state the limits from `specs/00-context.md` section 7?
- Does it avoid "quantum safe", "quantum proof", and compliance claims?
- Does it separate confirmed facts from inference?

## Output

Give the user a short list: each failed item, its location, and the fix. If all items pass, say so and name the tests you ran.
