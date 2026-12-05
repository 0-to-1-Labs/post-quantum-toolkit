# Limits and security notes

A security tool that hides its limits gives false assurance. This page states what the toolkit does not do.
Read it before you tell someone that a system is "post-quantum".

## The seven known limits

These apply to every tool in the toolkit.

1. **PQ key exchange protects confidentiality. It does not protect authentication.** Certificates stay classical on the public web: a public CA cannot issue a PQ certificate, and no setting changes that. A classical certificate is the weakest part of a PQ connection.
2. **A front proxy protects the client-to-proxy hop only.** The proxy-to-backend hop needs its own protection.
3. **The `compat` profile permits classical handshakes for old clients.** The default profile is `pq-required`; `compat` is your explicit choice. Those connections have no PQ protection: they have no protection against an attack on classical key exchange. This covers every TLS 1.2 connection.
4. **Hybrid handshakes are larger.** Some old network devices drop them.
5. **These tools do not make a system compliant** with CNSA 2.0, FIPS 140-3, or any other standard. That includes the `cnsa` profile.
6. **A classical certificate can be forged by an attacker who can attack its signature algorithm; the size of the key does not change that.** PQ key exchange does not stop an attacker who forges the certificate and intercepts the connection live. With a classical certificate, the certificate is the weakest part of the connection.
7. **A secret that crossed a classical connection before the change stays exposed.** These tools protect new connections only. Rotate such secrets.

## What a pass does and does not mean

When `pqtk-probe check` prints `PASS`, or an image prints `self-test PASS`:

| It means | It does not mean |
|---|---|
| A modern client got a hybrid or PQ group from this endpoint, in a real handshake. | Every client gets a hybrid group. Under `compat`, an old client gets a classical group. |
| The server prefers the hybrid group for each classical key share that the probe can send. | The server refuses every weak option. See `not_tested` in the result. |
| The server refused the handshakes that the profile does not permit, with a TLS alert. | The certificate is safe. A classical certificate is the weakest part of a PQ connection. |
| The endpoint that the probe connected to matches the profile. | Each hop behind or in front of that endpoint matches it. |
| | The system is compliant with a standard. |

## Limits per server

![Support matrix for nginx, HAProxy, Apache httpd, Traefik, Caddy, and Envoy](assets/support-matrix.svg)

These are limits of the upstream software, tested on the versions in the picture. The project does not patch a proxy; it reports each gap upstream.

### Cipher suites in TLS 1.3

**Caddy, Traefik, and Envoy accept `TLS_AES_128_GCM_SHA256` in TLS 1.3, and no setting changes that.**
Go `crypto/tls` and BoringSSL fix the TLS 1.3 suite list by design.

- These servers enforce the cipher list of a profile in TLS 1.2 only.
- `pqtk-caddy` and `pqtk-envoy` print a limit line at each start.
- The generator prints a warning, and refuses `cnsa` for these servers.
- `pqtk-probe check` fails these servers on the AES-128 test. `--allow-aes128-tls13` turns that failure into a finding, for `compat` and `pq-required` only.
- If you need the full cipher policy, use nginx, HAProxy, or Apache httpd.

### Groups

- **Caddy and Envoy support one hybrid group:** `X25519MLKEM768`. They reject the names `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
- **Envoy has no hybrid group with no setting.** It needs an explicit `ecdh_curves` list. With no list, a default client gets classical `X25519`.
- **`cnsa` works on nginx, HAProxy, and Apache httpd only.**

### The negotiated group in the access log

**Caddy, Traefik, and Apache httpd cannot log the negotiated group.**
For these servers you cannot see, per connection, which clients fall back to a classical group. Use the probe from outside, or a proxy that logs the group.

### One group list per listen socket

- **nginx:** `ssl_ecdh_curve` works only in the `http` block or in the default `server` of a listen socket. In another `server` block it has no effect, and nginx prints no warning.
- **Traefik:** a named TLS option applies only to a client that sends a server name from a `Host` rule. Use the option with the name `default`.

## Limits per tool

### Proxy images

- The self-test proves the local listener only. A load balancer in front of the container can still end TLS with a classical group. Run the probe from outside also.
- The self-test does not test the backend hop.
- `PQTK_BACKEND_TLS=on` encrypts the backend hop and accepts every certificate. It does not stop an active attacker. Use `verify` for a remote backend.
- `pqtk-caddy` and `pqtk-envoy` have no reload and no `tcp` mode.
- Each image README lists the limits of that proxy: [`pqtk-nginx`](../images/nginx/README.md), [`pqtk-haproxy`](../images/haproxy/README.md), [`pqtk-caddy`](../images/caddy/README.md), [`pqtk-envoy`](../images/envoy/README.md).

### Probe

- It uses one client library, rustls. It cannot offer `SecP384r1MLKEM1024`, `secp521r1`, `X448`, or a finite-field group. Each result names them under `not_tested`. `--cross-check` tests them with a local `openssl`.
- It cannot offer a TLS 1.2 suite with RSA key exchange, or a CBC suite.
- It does not validate the certificate chain unless you add `--verify-cert`.
- The SSH result is a prediction for a default OpenSSH 10.3 client. The probe does not complete an SSH key exchange.
- See [The probe](probe.md#limits-of-the-probe).

### Other tools

Each tool page ends with its own limits:
[the monitor](monitor.md#limits), [SSH hardening](ssh.md#limits), [client compatibility](client-compatibility.md#limits), [VPN pre-shared keys](vpn-psk.md#limits),
[distro remediation](distro-remediation.md#limits), [Kubernetes](kubernetes.md#limits), [the CI gate](ci-gate.md#limits), [the checker](checker.md#limits), and [private PKI](private-pki.md#limits).

### Config generator

- It makes the TLS fragment only. It does not edit a live server.
- A version below the tested range gives a fragment with the warning "not verified". Test the result.
- See [The config generator](config-generator.md#limits).

## Facts that are not verified

The project marks what it did not test. The most important open items today:

- **Earlier versions.** The minimum version of each proxy that supports a hybrid group is not verified. The data starts at the lowest version that a test covers.
- **Browsers against `cnsa`.** Not verified.
- **Non-browser clients.** Java, Python, .NET, old `curl`, and device clients are the unknown. The [client compatibility](client-compatibility.md) matrix has the tested clients.
- **Network devices.** The larger hello of a hybrid handshake can exceed one packet. The [client compatibility](client-compatibility.md) harness has a middlebox test.
- **Operating system packages.** Debian 13 has OpenSSL 3.5. Debian 12 and Ubuntu 22.04 and 24.04 have OpenSSL 3.0, which has no hybrid group. RHEL, Ubuntu 26.04, Alpine, and Amazon Linux are not verified.

[`specs/00-context.md`](../specs/00-context.md) has each fact with its confidence level.

## What the toolkit does not try to do

- **A cryptographic inventory.** Open source scanners exist for that: pqcscan, QU.I.R.K., pqaudit, and others. The toolkit does not rebuild them.
- **New cryptographic code.** The tools use upstream libraries only.
- **A fork of a proxy or a TLS library.**
- **Email, messaging, DNSSEC, JWT, disk encryption, software signing, and cryptocurrency.**
- **PQ certificates on the public web.** Public CAs cannot issue them today. The toolkit has no fix for this, and it invents none.

## How the tools behave

- **Fail closed.** If a self-test cannot confirm PQ key exchange, the tool exits non-zero and says why.
- **Refuse, do not weaken.** A tool that cannot apply a profile refuses. It does not apply a weaker policy in silence.
- **A refusal is proof only with a TLS alert.** A timeout proves nothing, and the probe reports an error, not a pass.
- **The probe connects only to the target that you name.** With `--cross-check` it runs one external program, `openssl`, with an argument list and no shell.
- **The generator makes no network connection.** The one exception is `detect --ssh`, which starts your own `ssh` client.
- **Logs carry no secret.** An access log line has no query string and no header value.

<!-- TODO: confirm the process for a vulnerability report. No SECURITY.md exists yet. -->
