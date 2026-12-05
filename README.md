# Post Quantum Toolkit

Open source tools that help a team move to post-quantum (PQ) cryptography fast, and prove the result.
The first target is TLS. SSH and private PKI follow.

## Why this project exists

On 2026-12-01, NSA published the advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956).
CISA, NSA, and ONCD released a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities), and eight large technology companies supported it.
The message is plain: move to PQ cryptography now.

The first step is often one server setting. The current official images of nginx, HAProxy, Caddy, and Envoy can already negotiate a hybrid key exchange.
The gap is not the software. The gap is **policy and proof**:

- Which setting is correct for my server and my version?
- Does my server prefer the hybrid group, or does it only list it?
- Which connections are still classical?

A config that looks right is not proof. Only a real handshake is proof.
Each tool in this toolkit reads the **negotiated group** from a real handshake, and fails closed when it cannot.

No government or company document names a broken algorithm. [Why post-quantum, and why now](docs/concepts.md) gives the facts and the open question.

## What you get

![The toolkit at a glance](docs/assets/toolkit.svg)

| Tool | What it does |
|---|---|
| [**Probe**](docs/probe.md) (`pqtk-probe`) | Makes real TLS handshakes and reports the negotiated group. Checks an endpoint against a profile. Reads the SSH key exchange list. |
| [**Proxy images**](docs/proxy-images.md) (`pqtk-nginx`, `pqtk-haproxy`, `pqtk-caddy`, `pqtk-envoy`) | The official proxy image with one added layer: a TLS policy, and a proof at startup. Your application does not change. |
| [**Config generator**](docs/config-generator.md) (`pqtk-config`) | Prints the correct TLS settings for a server that you run: nginx, HAProxy, Apache httpd, Caddy, Traefik, Envoy. |
| [**Fallback monitor**](docs/monitor.md) (`pqtk-monitor`) | Counts the connections that still use a classical group under `compat`. Tells you when you can move to `pq-required`. |
| [**SSH hardening**](docs/ssh.md) | Ansible roles. Each SSH server offers and prefers a hybrid key exchange. Weak keys get a controlled rotation. |
| [**Client compatibility**](docs/client-compatibility.md) | A test of real clients against the images, and a public matrix of the results. |
| [**VPN pre-shared keys**](docs/vpn-psk.md) (`pqtk-vpn`) | Adds a 256-bit pre-shared key to a tunnel, and proves that both ends use it. |
| [**Distro remediation**](docs/distro-remediation.md) | One playbook run gives a host with OpenSSL 3.0 a PQ-capable TLS front end. Reversible. |
| [**Kubernetes**](docs/kubernetes.md) (`pqtk-sidecar`) | Tested controller settings, a sidecar chart, and a cluster audit. |
| [**CI gate**](docs/ci-gate.md) (`pqtk-gate`) | Fails a build when a config, a manifest, or an image moves away from the profile. |
| [**Checker**](docs/checker.md) (`pqtk-check`) | Checks a domain and explains the result in plain words. |
| [**Private PKI**](docs/private-pki.md) | A reference private CA that issues ML-DSA certificates, for internal mTLS. |

## How the parts fit

```mermaid
flowchart LR
    client["Client<br/>browser, API client"]
    subgraph image["Proxy image: pqtk-nginx, pqtk-haproxy, pqtk-caddy, pqtk-envoy"]
        proxy["Official proxy<br/>not modified"]
        selftest["Startup self-test<br/>pqtk-probe check"]
    end
    backend["Your application<br/>no code change"]
    profiles[("profiles.toml<br/>one policy file")]
    gen["pqtk-config<br/>config generator"]
    own["A server that you run"]
    probe["pqtk-probe<br/>real handshakes"]

    client -- "TLS with a hybrid group" --> proxy
    proxy -- "plain or TLS" --> backend
    selftest -. "proves the profile" .-> proxy
    profiles --> selftest
    profiles --> gen
    profiles --> probe
    gen -- "TLS fragment" --> own
    probe -. "proves the negotiated group" .-> own
    probe -. "proves the negotiated group" .-> proxy
```

One data file, `profiles.toml`, holds the policy. Every tool reads it. One change updates every tool.

## Quick start

You need Docker with Compose, and this repository.

```
docker compose -f images/nginx/compose.yaml up -d
docker compose -f images/nginx/compose.yaml logs pqtk-nginx | grep -E 'self-test|limit'
```

The example builds `pqtk-nginx`, makes a test certificate, and puts the proxy in front of a sample backend.
The first line is the proof:

```
pqtk-nginx: self-test PASS: nginx/1.31.10, OpenSSL 3.5.9, profile pq-required, group X25519MLKEM768, cipher TLS_AES_256_GCM_SHA384
```

The example uses the default profile, `pq-required`. The proxy refuses every classical handshake.

Now check it yourself. The image holds the probe:

```
docker compose -f images/nginx/compose.yaml exec pqtk-nginx pqtk-probe check 127.0.0.1:8443 --profile pq-required
```

```
PASS: 127.0.0.1:8443 against the profile pq-required
negotiated_group: X25519MLKEM768
group_class: hybrid
cipher_suite: TLS_AES_256_GCM_SHA384
server_prefers_hybrid: true
```

(The output is shortened.) The exit code is 0 for a pass, 1 for a policy failure, and 2 for an error.

[Getting started](docs/getting-started.md) has the full path: your own certificate, your own backend, and the config generator for a server that you keep.

## Three profiles

![The three profiles: compat, pq-required, and cnsa](docs/assets/profiles.svg)

- **`pq-required`** is the default. It refuses every classical handshake.
- **`compat`** is your explicit choice, for old clients. Modern clients get a hybrid group. Old clients get a classical fallback. Those connections, and every TLS 1.2 connection, have no protection against an attack on classical key exchange.
- **`cnsa`** is the nearest match to CNSA 2.0. It is a best effort and makes no compliance claim.

[Profiles](docs/profiles.md) explains the tiers, the choice, and the move from `compat` to `pq-required`.

## What each server can do

![Support matrix for nginx, HAProxy, Apache httpd, Traefik, Caddy, and Envoy](docs/assets/support-matrix.svg)

These facts come from real handshakes against the official images. PQ support changes each month, so each entry has a date.
`docs/support-matrix.html` is the full table. The tool `pqtk-config matrix` makes it from the data.

## What the toolkit covers

![Six threats and what the toolkit does about each](docs/assets/threat-coverage.svg)

## Known limits

Read these before you rely on a tool. Each tool states the limits that apply to it.

1. PQ key exchange protects confidentiality. It does not protect authentication. Certificates stay classical on the public web: a public CA cannot issue a PQ certificate, and no setting changes that. A classical certificate is the weakest part of a PQ connection.
2. A front proxy protects the client-to-proxy hop only. The proxy-to-backend hop needs its own protection.
3. The default profile is `pq-required`. The `compat` profile is your explicit choice: it permits classical handshakes for old clients. Those connections have no PQ protection: they have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.
4. Hybrid handshakes are larger. Some old network devices drop them.
5. These tools do not make a system compliant with CNSA 2.0, FIPS 140-3, or any other standard.
6. A classical certificate can be forged by an attacker who can attack its signature algorithm; a larger key does not change that. PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live.
7. A secret that crossed a classical connection before the change stays exposed. These tools protect new connections only. Rotate such secrets.

[Limits and security notes](docs/limits.md) has the detail for each server and each tool.

## Documentation

| Page | Read it when |
|---|---|
| [The plain-language guide](docs/guide/README.md) | You are not a cryptographer and must act. |
| [Getting started](docs/getting-started.md) | You want a working result in ten minutes. |
| [Concepts](docs/concepts.md) | You want to know what a hybrid group is, and what the threat is. |
| [Profiles](docs/profiles.md) | You must select a profile, or plan the move from `compat` to `pq-required`. |
| [The probe: `pqtk-probe`](docs/probe.md) | You want to check an endpoint, by hand or in CI. |
| [The proxy images](docs/proxy-images.md) | You put a container in front of a workload. |
| [The config generator: `pqtk-config`](docs/config-generator.md) | You keep your own server and need the correct settings. |
| [The fallback monitor: `pqtk-monitor`](docs/monitor.md) | You run `compat` and plan the move to `pq-required`, or you need evidence. |
| [SSH hardening](docs/ssh.md) | You own a fleet of SSH servers. |
| [Client compatibility](docs/client-compatibility.md) | You must know which clients break under `pq-required`. |
| [VPN pre-shared keys](docs/vpn-psk.md) | You run WireGuard or IKEv2 tunnels. |
| [Distro remediation](docs/distro-remediation.md) | Your hosts have OpenSSL 3.0. |
| [Kubernetes](docs/kubernetes.md) | You end TLS in a cluster. |
| [The CI gate](docs/ci-gate.md) | You want to keep the fix. |
| [The checker: `pqtk-check`](docs/checker.md) | You want a verdict in plain words. |
| [Private PKI with ML-DSA](docs/private-pki.md) | You control the CA, the servers, and the clients. |
| [The Claude Code skill](docs/claude-skill.md) | You want Claude to run the tools for you. |
| [Certificates and the `weak` limit](docs/certificates.md) | A tool says that your certificate is weak. |
| [Limits and security notes](docs/limits.md) | You must know what the toolkit does not do. |
| [Questions and problems](docs/faq.md) | Something does not work, or a result is a surprise. |

The [documentation index](docs/README.md) lists every page. The specs in [`specs/`](specs/README.md) are the source of truth for the design.

## Use it with Claude Code

The repository ships a [Claude Code skill](docs/claude-skill.md). With it, you ask in plain words ("is api.example.com post-quantum?"), and Claude runs the tools and quotes the evidence.

```
/plugin install pqtk --marketplace <owner>/<repo>
```

<!-- TODO: replace <owner>/<repo> with the public repository path when it exists. -->

## Design rules

The project has seven hard rules. They explain most design decisions.

1. **Write no cryptography.** The tools use upstream libraries only: OpenSSL 3.5+, AWS-LC, BoringSSL, rustls, Go `crypto/tls`.
2. **Fork nothing.** Each image builds on the unmodified upstream image. A missing feature becomes an upstream patch.
3. **Prove every claim.** A config or image is "PQ" only when a test shows the negotiated group.
4. **Verify facts before you write them.** Each support fact has a source, a date, and a confidence level.
5. **Fail closed.** If a self-test cannot confirm PQ key exchange, the tool exits non-zero and says why.
6. **Make no security promise the tool cannot keep.** Each README states the limits.
7. **Pin and sign.** Base images and dependencies are pinned by digest or lockfile. Release artifacts get a signature.

## Build and test

| Part | Language | Commands |
|---|---|---|
| Probe (`crates/`) | Rust | `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, `cargo deny check` |
| Generator and test harness (`python/`) | Python 3.12+ | `uv sync --locked`, `uv run ruff check .`, `uv run mypy`, `uv run pytest` |
| Images (`images/`) | Docker Buildx | `docker build -f images/Dockerfile --target nginx -t pqtk-nginx:dev .` |

The targets of the image build are `nginx`, `haproxy`, `caddy`, `envoy`, and `probe`.
The end-to-end tests in `tests/e2e/` start real containers and assert the negotiated group.

```
specs/      Specs. One file per solution. The source of truth.
crates/     Rust workspace: the probe.
python/     Python packages: the config generator and the test harness.
images/     Container build files, one directory per proxy.
schemas/    JSON Schemas for the probe result, the access log, and the config fragment.
docs/       User documentation. docs/guide/ is the plain-language guide.
skills/     The Claude Code skill.
plans/      The build plan and the milestone reports.
```

## Contribute

A change starts from a requirement ID in a spec, for example `IMG-R4`. If the spec is wrong, change the spec first.
Write the test before the code. For TLS and SSH work, the test asserts the negotiated algorithm.

This project sends fixes upstream. [`specs/upstream-gaps.md`](specs/upstream-gaps.md) lists each gap that we found in nginx, Caddy, Traefik, Envoy, rustls, and other projects, with a patch outline.

## License

Apache-2.0. See [LICENSE](LICENSE).
