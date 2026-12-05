# 7. How to explain this to management

One page, no jargon. Change the words to fit your company.

## The short version

> Governments and the largest technology companies told everyone in December 2026 to upgrade their encryption sooner than planned.
> No public document names a broken algorithm. The upgrade protects our data against an attack on the old encryption.
> The first step is small and we can do it now. Some steps depend on our vendors. One part cannot be fixed by anyone yet.

Sources: [CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities), read 2026-12-02; [NSA advisory, PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), read 2026-12-03.

## Why now, if nothing is broken

Someone can copy our encrypted traffic today and keep it. If the old encryption fails later, they can read it then.
So the question is not "can they read it today". The question is "how long must this data stay secret".

Data that must stay secret for years: customer records, contracts, health data, source code, passwords and keys.

## What it costs

| Step | Effort | Depends on |
|---|---|---|
| Check what we have | Hours | Us |
| Turn on the new key exchange on our own servers | Hours to days | Our software versions |
| Update old software that cannot do it | Days to weeks | Our release process |
| Get answers and dates from vendors | Weeks | The vendors |
| Change the passwords and keys that crossed old connections | Weeks | Every team that owns a secret |

These are typical sizes, not a quote. Our inventory gives the real numbers.

## What we cannot buy

- No product makes us "quantum safe". A product that says so promises more than anyone can keep.
- The certificates that identify our website cannot be upgraded yet. No public provider can issue the new kind. Every company has this limit.
  The certificate is then the weakest part of each connection: someone who can attack the old signature method can pretend to be our website.
- These steps do not make us compliant with a standard. Compliance is a separate question.

## What can go wrong

- **Old systems stop connecting.** The new default refuses old encryption. An old partner system or device then cannot reach us.
  We can permit old encryption for those systems, as an explicit choice. Their connections are then not protected. So we measure them, and we set a date for their upgrade.
- **A later change removes the fix.** So we add an automatic check to our build process.

## What I need from you

1. Time for the first check and the first setting: this week.
2. A named owner for the inventory and for the vendor questions.
3. A decision on which data must stay secret the longest. That decides the order of the work.

## How we report progress

Three numbers, once per month:

1. The share of our public services that use the new key exchange.
2. The share of connections that still use the old one.
3. The number of vendors with a confirmed date.

**Check:** each number comes from a tool, not from a belief. The first comes from `pqtk-check`. The second comes from `pqtk-monitor report`.

Next: [8. Cloud quick references](08-cloud.md)
