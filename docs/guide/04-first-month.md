# 4. The first month

The first hour gave you the quick step. The first month finds what the quick step missed.

## 1. Make an inventory

Write down where your systems use cryptography: TLS, SSH, VPN, certificates, code signing, Wi-Fi, logins.
This is action 1 of the NSA advisory. Mark the systems with data that must stay secret for many years.
Source: [NSA advisory, PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), page 1, read 2026-12-03.

The toolkit is not an inventory scanner. Open source scanners exist; pqcscan is one.

**Check:** each public endpoint in the inventory has a `pqtk-check` result next to it.

## 2. Find your old clients

The default profile, `pq-required`, refuses each client that has no hybrid key exchange.
If you must serve such clients, the `compat` profile is your explicit choice. It lets old clients connect with a classical key exchange.
Those connections are not protected: they have no protection against an attack on classical key exchange.
Browsers are not the problem. The problem is other software: old scripts, Java services, monitoring agents, partner systems.

Under `compat`, run [the monitor](../monitor.md) on your access logs:

```
pqtk-monitor report --since 7d
```

It gives the share of classical connections and the clients behind them.
The [client compatibility](../client-compatibility.md) matrix shows which client versions can do a hybrid key exchange, and the setting that each one needs.

**Check:** the share of classical connections goes down week by week.

## 3. Look at internal traffic

A proxy at the edge protects the connection from the visitor to the proxy. It does not protect the connection from the proxy to your application, or from one service to the next.

List the internal hops that cross a network that you do not fully control: between data centers, between cloud accounts, to a partner.

**Check:** `pqtk-probe check internal-host:port --profile pq-required` from a machine inside the network.

## 4. Fix the backend hop

For a proxy image, the setting is `PQTK_BACKEND_TLS`. With `verify`, the proxy uses a hybrid key exchange to the backend and checks its certificate.
See [The backend hop](../proxy-images.md#the-backend-hop).

**Check:** run the probe against the backend itself, or read the backend's own log. The startup self-test of the image does not test this hop.

## 5. Plan the move to `pq-required`

`pq-required` is the default. It refuses every classical connection.
If you run `compat`, each classical connection is not protected. So plan the move to `pq-required`.
Do not switch on a guess. The monitor gives a readiness verdict when the classical share stays low for a full window.
See [Move from `compat` to `pq-required`](../profiles.md#move-from-compat-to-pq-required).

**Check:** `pqtk-probe check your-host:443 --profile pq-required`.

## 6. Lock the result

A later change can remove your fix: a copied config, a new service, an older base image.
[The CI gate](../ci-gate.md) fails a build that moves away from your profile.

**Check:** make a test change that removes the hybrid key exchange. The build must fail.

## 7. Start the rotation of old secrets

See [page 9](09-rotate.md). Do this after the connections are fixed, not before.

Next: [5. What you cannot fix yet](05-cannot-fix-yet.md)
