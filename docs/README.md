# Post Quantum Toolkit: documentation

Start with the page that fits your task.

## Find your path

```mermaid
flowchart TD
    start(["You want PQ key exchange for a TLS service"]) --> q0{"Do you know what the service negotiates today?"}
    q0 -- No --> probe["Check it: pqtk-probe tls host:port"]
    probe --> q1
    q0 -- Yes --> q1{"Can you put a container in front of the service?"}
    q1 -- Yes --> img["Use a proxy image"]
    q1 -- No --> gen["Use the config generator: pqtk-config"]
    gen --> q2{"Does pqtk-config accept your versions?"}
    q2 -- Yes --> load["Load the fragment into your server"]
    q2 -- "No, it refuses" --> up["Upgrade the TLS library.<br/>The message names the version."]
    img --> prove["Prove the result: pqtk-probe check"]
    load --> prove
```

## Pages

### Start

- [The plain-language guide](guide/README.md): ten short pages for people who are not cryptographers.
- [Getting started](getting-started.md): a working result in ten minutes.
- [Concepts](concepts.md): the threat, the hybrid group, the negotiated group, and a glossary.
- [Profiles](profiles.md): `pq-required` (the default), `compat`, and `cnsa`. How to select one.

### Tools for TLS

- [The probe: `pqtk-probe`](probe.md): check an endpoint by hand or in CI.
- [The proxy images](proxy-images.md): `pqtk-nginx`, `pqtk-haproxy`, `pqtk-caddy`, `pqtk-envoy`.
- [The config generator: `pqtk-config`](config-generator.md): the correct settings for a server that you run.
- [The fallback monitor: `pqtk-monitor`](monitor.md): count the classical connections under `compat`. Know when you can move to `pq-required`.

### Tools for more protocols, hosts, and clients

- [SSH hardening and key rotation](ssh.md).
- [Client compatibility](client-compatibility.md): which clients negotiate a hybrid group.
- [VPN pre-shared keys: `pqtk-vpn`](vpn-psk.md).
- [Distro remediation](distro-remediation.md): a host with OpenSSL 3.0.
- [Kubernetes](kubernetes.md): controller recipes, the `pqtk-sidecar` chart, and a cluster audit.

### Tools for authentication and policy

- [The CI gate: `pqtk-gate`](ci-gate.md): keep the fix.
- [The checker: `pqtk-check`](checker.md): a verdict in plain words.
- [Private PKI with ML-DSA](private-pki.md): PQ certificates for internal mTLS.

### Work with Claude

- [The Claude Code skill](claude-skill.md): ask in plain words; Claude runs the tools and quotes the evidence.

### Reference

- [Support matrix](support-matrix.html): each server, its tested versions, and the group list per profile. Made from the data; open it in a browser.
- [Certificates and the `weak` limit](certificates.md): what certificate strength means.
- [Handshake rate](handshake-rate.md): a measurement of the cost of a hybrid handshake.
- [Certificate chain sizes](pki-sizes.md): a measurement of the size of each certificate chain type, classical and PQ.
- [Full config examples](examples/): a complete file for Envoy and for Traefik.
- [Limits and security notes](limits.md): what the toolkit does not do.
- [Questions and problems](faq.md).

### Per-image pages

Each image has its own README with the settings and the limits of that proxy:
[`pqtk-nginx`](../images/nginx/README.md), [`pqtk-haproxy`](../images/haproxy/README.md), [`pqtk-caddy`](../images/caddy/README.md), [`pqtk-envoy`](../images/envoy/README.md).

### Design

The specs in [`specs/`](../specs/README.md) are the source of truth. [`specs/00-context.md`](../specs/00-context.md) holds the shared facts, with a confidence level for each.

## Conventions in these pages

- **Facts.** PQ support changes each month. A fact about a server carries the tested version and a date. An earlier version is not tested.
- **Output.** Example output is real output from the tools, shortened where the page says so.
