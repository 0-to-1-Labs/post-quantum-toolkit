# Plan: spec 12 — VPN pre-shared keys

Date: 2026-12-06. Status: built for WireGuard, strongSwan, and OpenVPN. The user decided the three questions of section 4 on 2026-12-06.
Order: fifth in `specs/README.md`, "Order of the remaining work".
Method: spec first, test first, and a fact from a real tunnel only.

## 1. What this plan gives

A team with a WireGuard or a strongSwan IKEv2 tunnel can add a 256-bit pre-shared key to it with no outage, prove that both ends use it, and replace it later.

## 2. What is known now

Spec 12 said that no fact in it was verified. These are verified now.
T: a real tunnel between two containers on 2026-12-06 (kernel 6.8, WireGuard tools 1.0.20250521, strongSwan 6.0.1 of Debian 13). P: the named primary source, read 2026-12-06.

### WireGuard

| Fact | Level |
|---|---|
| The pre-shared key is 32 bytes. With no key, the protocol uses 32 zero bytes. It goes into the second handshake message (`Noise_IKpsk2`). | P: wireguard.com/protocol |
| "WireGuard is not, by default, post-quantum secure. However, the pre-shared key parameter can be used to add a layer of post-quantum secrecy." | P: wireguard.com/known-limitations |
| `wg genpsk` makes the key. The file has 45 bytes (44 base64 characters and a line end). | P: `wg.8`; T |
| With the key on one end only, the session from before lives on for up to about three minutes. Then no new handshake completes, and the tunnel passes no traffic. It fails closed. | T |
| With the same key on both ends, the next handshake completes in seconds. | T |
| `wg show wg0` prints `preshared key: (hidden)`. **`wg show wg0 preshared-keys` and `wg show wg0 dump` print the key.** | T |
| WireGuard has no runtime field "this session used the key". The proof is indirect: this end has a key, and a handshake completed after the key was set. A peer with another key, or with none, cannot complete it. | T (the cases above) |

### IKEv2 with strongSwan

| Fact | Level |
|---|---|
| RFC 8784 (Standards Track, June 2020): the PPK "contains at least 256 bits of entropy". It protects the IPsec SAs and later IKE SAs. It does not protect the first IKE SA, and it does not protect authentication. | P: RFC 8784 |
| strongSwan 6.0.1 has `connections.<conn>.ppk_id`, `connections.<conn>.ppk_required`, and `secrets.ppk<suffix>` with `secret` and `id`. | P: `swanctl.conf.5` of the package; T |
| With the same PPK on both ends, the log says `using PPK for PPK_ID '<id>'`, and `swanctl --list-sas --raw` has `ppk=yes` for the IKE SA. | T |
| **An optional PPK fails open.** One end with a PPK that is not required, and a peer with none: the tunnel comes up with no PPK. | T |
| One end requires the PPK and the peer has none: `PPK required but peer does not support PPK`, no tunnel. Another PPK value on the peer: `AUTHENTICATION_FAILED`. | T |
| One end optional, the other required, the same PPK: the tunnel comes up with the PPK. | T |
| With no tunnel and no drop policy, traffic between the two hosts goes in clear. The test saw a ping pass with zero ESP states. | T |
| strongSwan 6.0.0 has ML-KEM and more than one key exchange (RFC 9370): `ke1_mlkem768` adds ML-KEM-768. | P: the 6.0.0 release notes; not tested |

### Others

| Fact | Level |
|---|---|
| OpenVPN `--tls-crypt` encrypts and authenticates the control channel with a static key. The man page says it "provides poor-man's post-quantum security, against attackers who will never know the pre-shared key (i.e. no forward secrecy)". The data channel keys come from the TLS session. | P: the OpenVPN 2.6 man page |
| Libreswan has `ppk=` (`propose`, `insist`, `never`) and `PPKS` secrets. Its man page calls the feature experimental. | P: `ipsec.conf.5`, `ipsec.secrets.5` |
| The Ansible role `githubixx/ansible-role-wireguard` (19.2.0, GPL-3.0-or-later) has no managed pre-shared key and no rotation. | P: its README |
| No Ansible module or role for a strongSwan PPK was found. The search was short. | Not verified |

Not verified: a primary source of NSA or NIST for the key size. The project does not fetch NSA pages. RFC 8784 gives the 256 bits.

## 3. What the facts change in spec 12

1. **The rollout differs by protocol.** WireGuard fails closed, so both ends must change inside the life of one session (about two minutes). strongSwan can do it with no window: first the PPK as optional on both ends, then the proof, then `ppk_required` on both ends.
2. **The strongSwan end state must be `ppk_required = yes` on both ends.** With an optional PPK, an attacker who can forge the classical authentication can remove the PPK (RFC 8784, section 6), and a peer with no PPK connects with no protection (T).
3. **The assess step must never run a command that prints a key.** It reads `wg show <if> dump` on the host and reports only whether the field is `(none)`.
4. **The proof is strong for strongSwan (`ppk=yes`) and indirect for WireGuard.** The report says which one it has.
5. **The Validation section names Molecule.** The user decided on 2026-12-05 that the pytest harness tests the roles.

## 4. Decisions for the user

1. **OpenVPN in version 1.** Proposed: no tool support; the docs give its status with the quote of its man page. `tls-crypt` hides the handshake with one static key for all clients; it does not mix a key into the session keys, and it has no forward secrecy.
2. **The form of the tool.** Spec 12 names a command `pqtk-vpn` and an Ansible role. Proposed: Ansible playbooks only (`vpn-assess.yml`, `vpn-psk.yml`), as for SSH. A tunnel has two ends, and Ansible reaches both; a local command sees one end.
3. **The secret store.** Proposed: the key is made on the controller with `wg genpsk` or the OS random source and stays in a file that Ansible Vault encrypts. Other stores come later.

**Answers (2026-12-06):** 1. **full support for OpenVPN**, after its fact tests; 2. playbooks only; 3. an Ansible Vault file.

## 5. Tasks (after the decisions)

| Task | Covers | Test that proves it |
|---|---|---|
| V1 Spec changes: the facts into spec 12 and `00-context.md`; the decisions; new IDs. | All | Spec review. |
| V2 Test hosts: two WireGuard hosts and two strongSwan hosts in containers, with a tunnel that passes traffic. | Validation | e2e: a ping through each tunnel. |
| V3 Assess: per tunnel and peer, whether a key is set, with no key in the output. | VPN-R1 | e2e: the report equals the tunnel state; the output and the files of the controller hold no key. |
| V4 Generate and apply, WireGuard: both ends inside one session life, the proof, the rollback. | VPN-R2 to VPN-R6, VPN-R8, VPN-R9 | e2e: traffic passes before, during, and after; a handshake after the change; a wrong key on one end stops the tunnel, and the rollback restores it. |
| V5 Generate and apply, strongSwan: optional, proof with `ppk=yes`, then required. | The same | e2e: `ppk=yes` on both ends; a peer with no PPK is refused at the end. |
| V6 Rotate, both protocols. | VPN-R7 | e2e: a new key on both ends; the interruption is measured and reported. |
| V7 Docs: the limits (authentication, a leaked key, the first IKE SA), OpenVPN and Libreswan status, PQ key exchange status. `crypto-change-review`. | VPN-R10 | The unit tests of the docs; the review list. |

**Gate after V4 and after V7: report to the user.**

## 5.1 Progress

| Task | State |
|---|---|
| V1 | Done. New IDs: VPN-R11 to VPN-R13. VPN-R1 and VPN-R8 changed. |
| V2 | Done. `tools/vpn-host` (Debian 13, systemd) and `tests/e2e/vpn_tunnels.py`. |
| V3 | Done. `ansible/vpn-assess.yml`. |
| V4 | Done. `ansible/vpn-psk-wireguard.yml`; `tests/e2e/test_vpn_wireguard.py`. |
| V5 | Done. `ansible/vpn-psk-strongswan.yml`; `tests/e2e/test_vpn_strongswan.py`. |
| V6 | Done for both: `pqtk_vpn_action=rotate`. |
| V7 | Done. |
| OpenVPN | Done. `ansible/vpn-psk-openvpn.yml`; 9 tests in `tests/e2e/test_vpn_openvpn.py`. New IDs: VPN-R14, VPN-R15. |

Facts found in the build (T, 2026-12-06):
- `swanctl --rekey --reauth` makes the new IKE SA with the settings of the old one. It takes no new PPK. A closed and newly started connection does.
- The first Vault step failed in a real run after the proof; the rollback restored both ends.
- A YAML folded text gives Jinja the two characters backslash and n, not a line end. The first digest check was wrong for that reason; a second run then changed the tunnel again.

## 6. Risks

- **A broken tunnel can cut the operator's own access** when Ansible reaches a host through that tunnel. The role must refuse that case or roll back alone on the host.
- **The key passes through the controller.** It is in memory and in a Vault file there. `no_log` must cover each task that holds it, and a test must search the output.
- **Containers share one kernel.** The WireGuard and IPsec code is the kernel of the Docker machine, not of a distribution.
