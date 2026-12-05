# 5. What you cannot fix yet

A guide that says "everything is fixed" is wrong. These things stay open.

## Certificates on the public web

Your certificate proves to a visitor that your site is your site. It uses a classical signature.

- **A public certificate authority cannot issue a post-quantum certificate for a website today.** The rules for public CAs do not permit it.
  Source: secondary sources only, [`specs/00-context.md`](../../specs/00-context.md) section 4.6, read 2026-12-02. Treat this as "reported".
- So a `pqtk-check` line that says your public certificate is classical is `EXPECTED`. It is not a failure of your setup.

**What a hybrid key exchange does not stop:** an attacker who can attack the signature algorithm can forge a certificate and intercept a connection live.
A hybrid key exchange protects recorded traffic. It does not protect against that attacker.
So a classical certificate is the weakest part of a connection with a hybrid key exchange. Treat this risk at the same level as recorded traffic.

### What you can do now

On the public web, nothing fixes this today. No setting and no product changes it.
A larger classical key is not a fix. It does not stop an attacker who can attack the signature algorithm.

You can ask your CA for a certificate with a current key size and hash. The NSA advisory gives RSA with 3072 bits or P-384 as the base size for roots.
That is a compatibility choice. It does not make the certificate safe.
Source: [NSA advisory, PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 2, read 2026-12-03.

**Check:** `pqtk-probe tls your-host:443` prints `cert_strength`. `classical` is the best value that a public CA can give today. It means a classical certificate with a current key size and hash. It is not a safe state. See [Certificates](../certificates.md).

### Inside your own organization

There the situation is different. You control the CA, the servers, and the clients, so you can use post-quantum certificates.
See [Private PKI with ML-DSA](../private-pki.md).

## Traffic that was already recorded

Nothing protects a session that someone recorded before your change. The new setting protects new connections only.

**What you can do:** change the secrets that crossed those old connections. See [page 9](09-rotate.md).

## Clients that you do not control

A partner's old system or a customer's old device can stay on a classical key exchange for years.
Under the default profile, `pq-required`, they do not connect.
Under `compat`, your explicit choice, they connect, and those connections are not protected.

**What you can do:** measure them with [the monitor](../monitor.md), and tell their owners.

## Servers that cannot limit the cipher

Caddy, Traefik, and Envoy accept the cipher `TLS_AES_128_GCM_SHA256` in TLS 1.3, and no setting changes that.
Source: [`specs/00-context.md`](../../specs/00-context.md) section 4.2.4, tested 2026-12-03 and 2026-12-04.

**What you can do:** if your policy needs AES-256 only, use nginx, HAProxy, or Apache httpd.

## What to watch

- **Your CA's announcements** about post-quantum certificates.
- **NIST's transition guidance.** NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", became final in October 2026.
  Source: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), verified 2026-12-03.
- **A statement from NSA** on the open question of [page 1](01-what-changed.md).

**Check:** put a date in your calendar, 60 days from now, to read this page again. The facts on it will change.

Next: [6. Questions to ask your vendors](06-vendor-questions.md)
