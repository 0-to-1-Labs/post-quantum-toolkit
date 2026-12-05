# 09 — Plain-language guide and checker

Prefix: `GDE`. Language: Python, Markdown. Phase: 3. Depends on: spec 11.

## Problem

Most people who must act on this are not cryptographers. They read alarming headlines and vendor marketing.
They need to know three things: am I affected, what do I do first, and how do I confirm it worked.

## Users

- A startup founder or lead engineer with no security team.
- An IT manager at a small or mid-size company.
- An enterprise engineer who must explain the work to management.

## Goals

- A short guide that a busy engineer can act on in one hour.
- One command that checks a domain and explains the result in plain words.
- Honest statements about what is known, what is inferred, and what is not fixed yet.

## Non-goals

- A full inventory or compliance report. Point to existing scanners.
- A hosted web service. The checker runs locally. Hosting is a later decision for the user.
- Legal or compliance advice.

## Existing work

- NSA, CISA, and NIST publish guidance aimed at agencies and large organizations.
- Vendor guides exist and favor the vendor's product.
- SSL Labs and similar testers report TLS quality. Verify their PQ reporting before the build.

## Design

### Part 1: The guide

A set of Markdown pages in `docs/guide/`, each one screen long where possible:

1. **What changed and what did not.** The facts from `00-context.md` section 1, with the open question stated plainly. The page does not name the planning assumption of section 1.6 as a fact; it says what to do if classical public-key cryptography fails, and that the date is unknown.
2. **Are you affected?** A decision list by situation: you use a cloud CDN or load balancer; you run your own proxy; you run Kubernetes; you have only SaaS.
3. **The first hour.** Check your domains. Turn on hybrid key exchange where it is a setting. Update SSH.
4. **The first month.** Inventory, old clients, internal traffic, backend hops.
5. **What you cannot fix yet.** Public certificates: a public CA cannot issue a PQ certificate, and the page invents no mitigation. A classical certificate is the weakest part of a PQ connection. What to watch for.
6. **Questions to ask your vendors.** A short list for cloud, CDN, SaaS, and appliance vendors.
7. **How to explain this to management.** One page, no jargon.
8. **Cloud quick references.** Where the setting lives in AWS, Google Cloud, Azure, and Cloudflare, with verification dates.
9. **Rotate what was exposed.** A runbook for credential rotation after the move to PQ key exchange:
   1. Fix the transport first. A secret rotated over a classical connection is exposed again.
   2. List the services that carried classical traffic. Use `pqtk-monitor exposure` (spec 06) and `pqtk-check`. With no monitor history, assume every service.
   3. Rank the secrets: long-lived first (API keys, database passwords, signing keys, SSH keys, OAuth client secrets, session-signing keys), then user passwords and tokens.
   4. Rotate over a connection that `pqtk-probe` shows as hybrid. Record the date.
   5. Revoke the old secret. Confirm that it no longer works.
   The page states the limit plainly: rotation does not protect data that was already recorded, only future use of the secret.
10. **Outside this project.** One short paragraph each, with links to primary sources and no tool: encrypted email (PGP, S/MIME), messaging applications, disk and backup encryption, cryptocurrency. VPN keys point to spec 12.
    Three items get more weight (2026-12-04), because they rest on classical signatures and a forged signature is a near-term threat: **JWT and other signed tokens**, **DNSSEC**, and **software and firmware signing**. They stay out of scope for the tools. Each one gets a short "what to do now" entry: what breaks if the signature algorithm fails, the steps a team can take today, and at least one outside primary source (GDE-R15).

Rules for the guide:
- Each factual claim links to a source and carries a date.
- Each instruction ends with a way to verify the result.
- Label inference as inference.

### Part 2: The checker

```
pqtk-check example.com [--ports 443,22] [--json]
```

It wraps `pqtk-probe` and prints a short verdict per endpoint:

```
example.com:443  TLS 1.3
  Key exchange:  X25519MLKEM768 (hybrid)      GOOD: recorded traffic stays protected
  Old clients:   accepted (secp384r1)         ACTION: these connections have no protection against an attack on classical key exchange
  Certificate:   ECDSA P-256 (classical)      EXPECTED: no public CA issues PQ certificates yet; the certificate is the weakest part of this connection
  Next step:     see docs/guide/04-first-month.md
```

Each verdict line has a status, a one-sentence reason, and a pointer into the guide.
Statuses: `GOOD`, `NOTE`, `EXPECTED`, `ACTION`, `UNKNOWN`.

The checker also takes a file of hosts and prints a summary table.

### Part 3: Install

`pipx install` or `uvx`, a single binary through the probe, and a container image.

## Requirements

- **GDE-R1** The guide covers the ten pages listed above.
- **GDE-R2** Each factual claim in the guide has a source link and a verification date.
- **GDE-R3** A CI job fails when a claim's verification date is older than 60 days.
- **GDE-R4** `pqtk-check` reports key exchange, classical acceptance, and certificate class for a TLS endpoint.
- **GDE-R5** `pqtk-check` reports the SSH key exchange status for an SSH endpoint.
- **GDE-R6** Every verdict line has a status, a reason of one sentence, and a guide pointer.
- **GDE-R7** `pqtk-check` never calls a classical certificate on a public site a failure. It marks it `EXPECTED`, and the reason says that the certificate is the weakest part of the connection and that no public CA issues a PQ certificate. See GDE-R14 for a `weak` certificate. (Changed 2026-12-04. The class is `classical` in spec 11; its former name was `interim`.)
- **GDE-R8** `pqtk-check` accepts a host list and prints a summary.
- **GDE-R9** `--json` output uses the spec 11 schema plus the verdict fields.
- **GDE-R10** The guide reads at a general technical level. Test it with at least three readers outside security.
- **GDE-R11** The guide is written so it can be translated. Keep sentences short and avoid idiom.
- **GDE-R12** The cloud quick references are tested against real accounts or marked untested.
- **GDE-R13** The rotation runbook (page 9) gives an ordered procedure, names the tool command for each step that has one, and states what rotation does not fix.
- **GDE-R14** `pqtk-check` reports the cipher suite and the certificate strength (`pq`, `classical`, `weak`) from spec 11. A `weak` public certificate gets status `ACTION`, never `EXPECTED`: the key or the hash is weak against the attacks of today. The action is a certificate with a current key size and hash; the text does not call that certificate safe. (Changed 2026-12-04.)
- **GDE-R15** Page 10 has a "what to do now" entry for JWT and signed tokens, for DNSSEC, and for software and firmware signing. Each entry has an outside primary source with a date and names no project tool.
- **GDE-R16** `pqtk-check` gives classical acceptance the status `ACTION`. No verdict text says that a classical connection or certificate is protected until a future event.

## Security requirements

- The checker contacts only the hosts the user names.
- The guide makes no claim that a tool makes a system "quantum safe". Use exact terms.
- The checker sends no telemetry.

## Validation

- Golden-output tests for the checker against the spec 01 images under each profile.
- Reader tests for GDE-R10, with notes on where readers got stuck.
- A link checker and the date check from GDE-R3 in CI.

## Upstream plan

- Offer corrections to public guidance where it is out of date.
- Ask SSL Labs-style testers to show the negotiated group, if they do not.

## Open questions

1. Should the user host a public web checker later? It adds abuse and cost concerns.
2. Which cloud products need a quick reference first? Use spec 05 and user feedback.
3. What reading level and which languages come first?

## Facts to verify

All of `00-context.md` section 4, on the day each guide page is written.
