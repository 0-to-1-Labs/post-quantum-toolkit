# Questions and problems

## Questions

### Is my site broken today?

No public document says so. The NSA advisory and the joint statement name no broken algorithm.
The statement says that recent advances "do not present an immediate and widespread threat".
One reason to act now is recorded traffic: an attacker can record a session today and decrypt it later.
A second reason is the certificate: an attacker who can attack its signature algorithm can forge it. See [Concepts](concepts.md).

### My server supports `X25519MLKEM768`. Am I done?

Not yet. "Supports" is not "negotiates". Three things can still go wrong:

1. The server lists the hybrid group and prefers a classical one. See [the preference trap](concepts.md#the-preference-trap).
2. A load balancer or CDN in front of the server ends TLS with its own settings.
3. Your clients do not offer a hybrid group.

Run `pqtk-probe check <host:port> --profile pq-required` from outside your network. That is the proof.
If you chose `compat` for old clients, name `--profile compat`. The classical connections of those clients are not protected.

### Does this make me quantum-safe?

No tool can promise that. A hybrid key exchange protects the confidentiality of new sessions against "harvest now, decrypt later".
It does not protect your certificate, your old traffic, or secrets that already crossed a classical connection.
A classical certificate is the weakest part of a PQ connection.
[Limits and security notes](limits.md) has the full list.

### Does this make me compliant with CNSA 2.0 or FIPS 140-3?

No. The toolkit makes no compliance claim. That includes the `cnsa` profile, which is a best effort.

### Why is the default fallback `secp384r1` and not `X25519`?

For a compatibility reason only. `secp384r1` is the CNSA 1.0 choice, and old client fleets follow those rules.
It is not a security reason. Every classical group has the same standing: none protects the key exchange. A larger curve is not safer.
The fallback applies under `compat` only, and `compat` is your explicit choice. The default profile, `pq-required`, has no fallback.
The fallback list is a setting: `PQTK_FALLBACK_GROUPS`.

### Why a hybrid group and not pure ML-KEM?

For compatibility. `X25519MLKEM768` is what browsers and OpenSSL 3.5 offer by default, so it works with the most clients.
A hybrid group is safe because of its PQ part only. Do not count the classical part as protection.
The `cnsa` profile puts pure `MLKEM1024` first, because the CNSA 2.0 TLS draft accepts that group only.

### Is a hybrid handshake slower?

A little. The project measured full handshakes on one host. The hybrid rate was 0.83 to 0.93 of the `X25519` rate, for the four images.
The default classical fallback of `compat`, `secp384r1`, was slower than both. [Handshake rate](handshake-rate.md) has the numbers and how to read them.
Measure on your own hardware before you plan capacity.

### Which proxy image do I select?

`pqtk-nginx` or `pqtk-haproxy`, if you have no preference. They apply all three profiles and the full cipher policy, and they log the negotiated group.
See the table in [The proxy images](proxy-images.md#the-four-images).

### Can I use the toolkit with a server that I already run?

Yes. Use [the config generator](config-generator.md) for nginx, HAProxy, Apache httpd, Caddy, Traefik, and Envoy. Then prove the result with the probe.

### My distro has OpenSSL 3.0. What can I do?

OpenSSL 3.0 to 3.4 has no hybrid group. Debian 12 and Ubuntu 22.04 and 24.04 ship OpenSSL 3.0.
Today: put a proxy image in front of the service. The image brings its own OpenSSL 3.5, and the old server becomes the backend.
Or use [distro remediation](distro-remediation.md): a playbook that does this for you, and that can roll back.

### How is this different from pqcscan and other scanners?

A scanner reports the groups that a server **supports**. The probe reports the group that a handshake **negotiated**, and whether the server prefers it.
The toolkit does not replace an inventory scanner. The project uses pqcscan as an independent cross-check in its own tests.

### Can I get a PQ certificate?

Not from a public CA today. So a public certificate stays classical, and it is the weakest part of a PQ connection. The public web has no fix for this.
A private CA can issue ML-DSA certificates, for clients that support them. See [Private PKI with ML-DSA](private-pki.md).
See [Certificates](certificates.md).

## Problems

### The container exits at startup

That is the fail-closed design. Read the last lines on stderr; they name the reason.

```
docker compose -f images/nginx/compose.yaml logs pqtk-nginx
```

| The message says | Cause | Do this |
|---|---|---|
| The profile cannot be applied | The proxy cannot do it, for example `cnsa` on `pqtk-caddy` or `pqtk-envoy`. | Use `pqtk-nginx` or `pqtk-haproxy`, or another profile. |
| A setting is refused | A value has a character that is not permitted, or the image does not have that mode. | Compare with the table in [Settings](proxy-images.md#settings). |
| The self-test failed | The proxy started, and the handshakes did not prove the profile. | Read the `failure:` lines. With `PQTK_CONFIG`, your config does not match `PQTK_PROFILE`. |
| The key cannot be read | The image runs as uid 101. | Make the certificate and key readable by uid 101. |

### The log shows `secp384r1` and I expected a hybrid group

The client did not offer a hybrid group, so it got the classical fallback of `compat`. The server does what `compat` permits.
That connection is not protected: it has no protection against an attack on classical key exchange.
Under the default profile, `pq-required`, the server refuses that client.
Check the client: `curl --version` shows its TLS library. An OpenSSL client needs version 3.5 or later.
The `curl` of macOS, for example, uses a library with no hybrid group.

### `openssl s_client` shows no "Negotiated TLS1.3 group" line

`s_client` has two output formats. The format depends on the group type:

- A hybrid or PQ group: `Negotiated TLS1.3 group: X25519MLKEM768`
- A classical group: `Peer Temp Key: ECDH, secp384r1, 384 bits`

So no "Negotiated" line means a classical handshake, not "no result". Search for both:

```
openssl s_client -connect localhost:8443 -brief </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Peer Temp Key'
```

### `pqtk-probe check` fails on the AES-128 test, on Caddy, Traefik, or Envoy

These servers cannot refuse `TLS_AES_128_GCM_SHA256` in TLS 1.3. No setting changes that.
Add `--allow-aes128-tls13` to report it as a finding. The flag has no effect under `cnsa`.
For the full cipher policy, use nginx, HAProxy, or Apache httpd.

### `pqtk-probe` exits with code 2

Code 2 is an error, not a policy failure: the probe could not prove the result.
Common causes: the host or port is wrong, a firewall drops the connection, the server closed the connection with no TLS alert, or `--verify-cert` found no trust root.
With `--cross-check`, code 2 also means that the local `openssl` is missing or older than 3.5.

### `server_prefers_hybrid: false`

The server lists a hybrid group and selects a classical group when the client sends a classical key share.
On nginx, HAProxy, and Apache httpd: the group list uses `:` where it needs `/` between the tiers. Generate the fragment with `pqtk-config`.
On nginx, also check where the directive is. `ssl_ecdh_curve` in a non-default `server` block has no effect.

### `pqtk-config` refuses my versions

Your TLS library has no hybrid group: OpenSSL before 3.5.0, or Go before 1.24. The message names the version that you need.
A warning "not verified" is different: your version is below the tested range, and the tool still prints the fragment. Test the result.

### A hybrid handshake hangs or resets on one network

The first message of a hybrid handshake is larger and can exceed one packet. Some old network devices drop it.
Compare `pqtk-probe tls <host:port>` with `pqtk-probe tls <host:port> --mode classical-only` from the same network.
If only the classical one completes, look at the devices on the path. The [client compatibility](client-compatibility.md) harness has a middlebox test.

### The startup output says that my certificate is weak

That is a finding, not a failure. Most public certificates are `weak` today. See [Certificates](certificates.md).
