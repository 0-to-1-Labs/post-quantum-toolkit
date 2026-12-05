# 1. What changed and what did not

## What happened

- **On 2026-12-01, NSA published an advisory:** "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956). It tells the owners of US National Security Systems to speed up the move to post-quantum (PQ) cryptography.
  Source: [NSA advisory, PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), read 2026-12-03.
- **ONCD, NSA, and CISA released a joint statement.** It says that US companies "have disclosed discoveries that impact the security of some cryptography currently in use."
  Source: [CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities), read 2026-12-02.
- **Eight technology companies signed a statement of support:** Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle.
  Source: [company joint statement](https://openai.com/index/joint-statement-post-quantum-cryptography/), read 2026-12-02.

## What did not change

- **No document names a broken algorithm.** The advisory names no attack and no threat. The joint statement says that recent advances "do not present an immediate and widespread threat to that cryptography."
  Source: the CISA joint statement and the NSA advisory above, read 2026-12-02 and 2026-12-03.
- **Your encrypted connections work today as they did last month.** Nothing in the documents says that you must turn a service off.
- **The post-quantum standards are not new.** NIST published them on 2024-08-13: ML-KEM for key exchange and ML-DSA for signatures.
  Sources: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), verified 2026-12-03.

## The open question

The advisory tells its readers to look for algorithms that are not in the NSA suites. Its examples include "elliptic curves other than P-384 or P-521".
The common 256-bit curves (P-256, X25519, Ed25519) are in that group.

Two readings exist:

1. **Inference, by a cryptographer:** 256-bit curves are "likely broken or significantly weaker than we thought."
   Source: [Filippo Valsorda's analysis](https://words.filippo.io/nsa-advisory/), read 2026-12-02.
2. **A second reading:** those curves were never in the NSA suites, so the list is routine compliance language. The advisory's own words fit this reading: it calls the list "algorithms not approved in CNSA 2.0 or CNSA 1.0".

NSA has confirmed neither reading. This guide does not select one.

**Do not act on a social media post.** Some posts say that all classical cryptography is at near-term risk. They give no evidence, and no primary source confirms them.

## What this means for you

Two risks, and they are different:

| Risk | In plain words | Can you act now? |
|---|---|---|
| Recorded traffic | Someone records your encrypted traffic today and decrypts it later. | **Yes.** It is often one server setting. See [page 3](03-first-hour.md). |
| Forged identity | Someone forges your certificate and pretends to be you. | **Not fully.** See [page 5](05-cannot-fix-yet.md). |

Start with the first risk. The fix exists, and the damage has already started for data that must stay secret for years.
The second risk is at the same level. Your certificate is the weakest part of a connection that has the new key exchange.

Plan for the case that classical public-key cryptography fails. No public document gives a date for that. So do not wait for one.

## Check

Check what your own site negotiates today:

```
pqtk-check example.com
```

The line "Key exchange" tells you if recorded traffic stays protected.

Next: [2. Are you affected?](02-are-you-affected.md)
