# 9. Rotate what was exposed

A password or key that crossed a classical connection can be in someone's recording.
If that recording is decrypted later, the secret is known. A new key exchange does not change the past.

So after you fix the connections, change the secrets. This page is the procedure.

**The limit, stated plainly:** rotation protects the future use of a secret. It does not protect data that was already recorded.

## The order matters

```mermaid
flowchart TD
    a["1. Fix the transport"] --> b["2. List the services that<br/>carried classical traffic"]
    b --> c["3. Rank the secrets"]
    c --> d["4. Rotate over a<br/>hybrid connection"]
    d --> e["5. Revoke the old secret.<br/>Confirm that it fails."]
    e --> f{"More secrets?"}
    f -- Yes --> d
    f -- No --> g(["Done. Record the dates."])
```

## Step 1: Fix the transport first

A secret that you rotate over a classical connection is exposed again.
Do [the first hour](03-first-hour.md) before this page.

**Check:** `pqtk-probe check <host:port> --profile pq-required` gives `PASS` for each service that carries a secret.

## Step 2: List the services that carried classical traffic

```
pqtk-monitor exposure --since 2026-12-01
```

Per service, the report gives the first and last classical handshake, and the count.
Use `pqtk-check` for the services that the monitor does not see.

The monitor knows nothing about traffic before it started. With no monitor history for a service, **assume that the service is exposed.**

**Check:** each service in your inventory is on the list as "exposed", "not exposed", or "unknown". Treat "unknown" as "exposed".

## Step 3: Rank the secrets

Rotate the long-lived secrets first. A secret that lives for years has the longest exposure.

| Order | Secrets |
|---|---|
| First | API keys, database passwords, signing keys, SSH keys, OAuth client secrets, session-signing keys |
| Then | User passwords and tokens |

For each secret, write down the owner, the systems that use it, and how to rotate it.

**Check:** each secret on the list has an owner.

## Step 4: Rotate over a hybrid connection

Change the secret through a connection that the probe shows as hybrid.
That includes the connection to the admin console or the API where you make the change.

```
pqtk-probe tls console.example.com:443
```

`group_class: hybrid` is the result that you need. Then rotate, and record the date.

**Check:** the new secret works in every system that uses it.

## Step 5: Revoke the old secret

A rotation that leaves the old secret valid protects nothing. Revoke it.

**Check:** try the old secret. It must fail.

## Special cases

- **SSH keys.** See [SSH hardening and key rotation](../ssh.md). Host keys and user keys have their own procedure.
- **VPN pre-shared keys.** See [VPN pre-shared keys](../vpn-psk.md).
- **Certificates.** A certificate's private key is a secret also. Issue a new certificate with a new key; do not reuse the old key.
- **Secrets that a vendor holds.** Ask question 13 on [page 6](06-vendor-questions.md).

## What to keep as evidence

- The exposure report, as JSON or CSV.
- The list of secrets, with the rotation date and the revocation date for each.
- The probe result for each connection that you used.

Next: [10. Outside this project](10-outside.md)
