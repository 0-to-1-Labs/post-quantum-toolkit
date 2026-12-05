# 8. Cloud quick references

When a cloud provider ends TLS for you, the provider decides the key exchange. This page says where to look.

**Status of this page: untested.** No entry below is tested against a real account.
An entry says only what a source reports, with the date that someone read it. Check each one yourself before you rely on it.

<!-- TODO: test each provider against a real account and replace "untested" with the test date (GDE-R12). Add the exact setting name and its location for each provider. -->

## The check that works for every provider

You do not need the provider's console to know the result. Ask the endpoint:

```
pqtk-check your-domain.com
pqtk-probe check your-domain.com:443 --profile pq-required
```

The probe sees what your visitors see. Run it from outside your network.

## Two connections, not one

```mermaid
flowchart LR
    v["Visitor"] -- "Connection 1<br/>the provider's setting" --> e["Provider edge:<br/>CDN or load balancer"]
    e -- "Connection 2<br/>your setting and theirs" --> o["Your origin server"]
```

The probe from outside tests connection 1 only. Connection 2 needs its own check:
run the probe against the origin from inside your network, or read the origin's own log.

## Providers

| Provider | What a source reports | Source and date | Tested |
|---|---|---|---|
| Cloudflare | Cloudflare publishes a support page for post-quantum key agreement, for visitors and for the connection to the origin. | [Cloudflare PQC support](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/index.md), read 2026-12-02 | Untested |
| Google Cloud | Load balancers are reported to enable hybrid groups by default from October 2026. | A secondary source, [`specs/04-kubernetes.md`](../../specs/04-kubernetes.md), read 2026-12-02 | Untested |
| AWS | Not researched. | — | Untested |
| Azure | Not researched. | — | Untested |

<!-- TODO: research AWS (ALB, NLB, CloudFront, API Gateway) and Azure (Application Gateway, Front Door) with the verify-upstream-fact skill. -->

## What to look for in a provider console

The words differ per provider. Look for these things:

1. **A TLS policy or security policy** on the load balancer or the CDN. A policy is a named list of TLS versions and algorithms.
2. **A minimum TLS version.** Set it to 1.3 where your clients permit. A hybrid key exchange exists in TLS 1.3 only.
3. **A post-quantum or hybrid option,** by a name such as `X25519MLKEM768`.
4. **The origin settings:** how the provider connects to your server.

If you cannot find the setting, ask. [Page 6](06-vendor-questions.md) has the questions.

## A load balancer that passes TLS through

Some load balancers do not end TLS. They pass the encrypted connection to your server, and your server's setting decides.
A hybrid handshake has a larger first message, which can exceed one packet. Some old network devices drop it.
Whether a given cloud load balancer passes it correctly is **not verified** here.

**Check:** `pqtk-probe tls your-domain.com:443` through the load balancer. A hybrid result proves that the path passes it.

Next: [9. Rotate what was exposed](09-rotate.md)
