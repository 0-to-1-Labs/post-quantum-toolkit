# Plan: follow-up work from the user decisions of 2026-12-06

Date: 2026-12-06. Status: in work. Each row is a user decision from the Q&A of that day.
The order is by cost and by what the next rows need. Spec 04 (Kubernetes) follows this list.

| # | Work | Spec | State |
|---|---|---|---|
| F1 | The client matrix and the middlebox test run in the weekly job only; each push runs a guard set. | 05 (CMP-R15) | Done. |
| F2 | The revert of each role survives a restart of the host: SSH guard, VPN roles, front end role. | 07 (SSH-R29), 12 (VPN-R16), 03 (DST-R16) | Built: the role `pqtk_revert`. A restart test per role family. |
| F3 | A TLS backend on the host itself for the front end role, methods A and B. | 03 (DST-R19) | Built for method B; method A came with F8. |
| F4 | The images: HTTP/2 in the http mode of nginx, HAProxy, and Envoy; `PQTK_ALPN` in the tcp mode. Then gRPC and `libpq` rows in the client matrix. | 01 (IMG-R43, IMG-R44), 05 | Built. |
| F5 | The VPN assess report names a strongSwan connection whose traffic goes in clear while the tunnel is down. | 12 (VPN-R17) | Built. |
| F6 | An option of the SSH role: `PubkeyAcceptedAlgorithms` with the PQ type on a host whose crypto policy refuses it. | 07 (SSH-R30) | Built. |
| F7 | WireGuard interfaces of systemd-networkd in the VPN role. | 12 (VPN-R18) | Built. |
| F8 | The images permit a classical backend hop to a loopback address, with a setting. Then method A of the front end role can use a TLS-only old server. | 01 (IMG-R45), 03 (DST-R19) | Built. |

Decided with no work: port 8443 of the front end stays open (spec 03).
