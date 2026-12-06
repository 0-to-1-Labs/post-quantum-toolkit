# 12 — VPN pre-shared keys

Prefix: `VPN`. Language: Ansible, Python. Phase: 2. Depends on: none.

Status: WireGuard, strongSwan, and OpenVPN are built (2026-12-06; `plans/vpn-psk.md`). The facts of each are verified with real tunnels; the plan has the table. OpenVPN is in version 1 by a user decision of 2026-12-06.

## Problem

Site-to-site and remote-access VPN tunnels carry internal traffic for years. Their key exchange is classical in most deployments.
A recorded tunnel can be decrypted later if the key exchange fails.
A full move to a PQ key exchange needs new software versions on both ends. A pre-shared symmetric key needs one config change per peer.
Several VPN protocols can mix a pre-shared key (PSK) into the session key. Then the tunnel stays confidential if the classical key exchange fails, as long as the PSK stays secret.
A PSK is a symmetric key, so the planning assumption of `00-context.md` section 1.6 does not weaken it.
Few teams use the setting, and the key handling is easy to get wrong.

## Users

- A startup engineer who runs WireGuard between a few hosts.
- An enterprise network team with IPsec tunnels between sites and to partners.

## Goals

- Add a 256-bit PSK to an existing tunnel with a tested procedure and no outage.
- Prove that the PSK is in use on both ends.
- Rotate the PSK on a schedule.

## Non-goals

- A new VPN product, or a change to any VPN protocol.
- PQ key exchange in VPN protocols. Record the upstream status; do not build for it in version 1.
- Hosted VPN services and mesh products (for example Tailscale, cloud VPN gateways). Document their status only.
- Key distribution infrastructure. The tool works with a secret store that the user already has.
- Authentication. A PSK protects confidentiality. Peer authentication stays classical, so an attacker who can forge the peer's signature can still impersonate a peer in a live connection. The docs say so.

## Existing work

- WireGuard has an optional pre-shared key per peer, 32 bytes, made by `wg genpsk` (P: wireguard.com/protocol, `wg.8`; T).
- IKEv2 has post-quantum pre-shared keys (PPK) in RFC 8784 (P). strongSwan 6.0.1 implements it (T). Libreswan has `ppk=` and calls it experimental (P: its man pages; not tested).
- OpenVPN has `tls-crypt` and `tls-crypt-v2`. They encrypt and authenticate the control channel with a static key; the data channel keys come from the TLS session (P: the 2.6 man page). The man page says: "poor-man's post-quantum security, against attackers who will never know the pre-shared key (i.e. no forward secrecy)". It hides the key exchange; it does not mix a key into the session keys. Not tested.
- The Ansible role `githubixx/ansible-role-wireguard` (19.2.0, GPL-3.0-or-later) has no managed pre-shared key and no rotation (P: its README). No role for a strongSwan PPK was found in a short search. So reuse is not possible; the license of the WireGuard role also differs from this project (Apache-2.0).

## Design

The tool is a set of Ansible playbooks (user decision, 2026-12-06: no `pqtk-vpn` command). A tunnel has two ends, and Ansible reaches both: it can change them together and prove the result. A local command sees one end.

| Playbook | What it does |
|---|---|
| `ansible/vpn-assess.yml` | Part 1. It reports each WireGuard peer and each strongSwan connection of each host. |
| `ansible/vpn-psk-wireguard.yml` | Parts 2 to 4 for one WireGuard tunnel. Its two hosts are the two ends. |
| `ansible/vpn-psk-strongswan.yml` | Parts 2 to 4 for one strongSwan IKEv2 connection. |
| `ansible/vpn-psk-openvpn.yml` | Parts 2 to 4 for one OpenVPN tunnel with one server and one client. |

### Part 1: Assess

A shell script on the host reads `wg show <interface> dump` and `swanctl --list-conns` and `--list-sas --raw`. It prints, per peer or connection: whether a key is set, whether the runtime state proves its use, the key exchange algorithm, and the cipher.
**`wg show <interface> dump` and `wg show <interface> preshared-keys` print each key (T).** So the script reads the dump on the host with awk and prints only "yes" or "no". No key comes to the controller.

### Part 2: Generate and apply

- **The key.** WireGuard: `wg genpsk` on the first host. strongSwan has no command for a PPK: 32 bytes from `/dev/urandom` of the first host, as hex, with an id that holds the time and no part of the key. The project has no key code of its own.
- **The store (user decision, 2026-12-06).** The key goes through the memory of the controller into a file that Ansible Vault encrypts: `pqtk-vpn-keys/<tunnel>.vault`. The playbook encrypts before it writes. `pqtk_vpn_vault_password_file` names the file with the Vault password. A later run reads the key from the Vault file, so a run can be repeated. Each task that holds the key has `no_log`.
- **On the host.** WireGuard with `wg-quick`: a file `/etc/wireguard/pqtk-<interface>-<digest of the peer's public key>.psk` with mode 0600, and one `PostUp` line in the conf file that loads it. WireGuard with systemd-networkd: the file is in `/etc/systemd/network/` with mode 0640 and the group `systemd-network`, and the `.netdev` file names it with `PresharedKeyFile=` in the section of the peer. The config file holds no key. The role stops if the config has a `PresharedKey` line, and on an interface that neither of the two manages. strongSwan: a file `/etc/swanctl/conf.d/pqtk-ppk-<connection>.conf` with mode 0600; swanctl adds its settings to the connection of the same name (T).
- **The order of the change differs by protocol (T).**
  - WireGuard fails closed: with the key on one end only, the next handshake fails. The session from before lives on for up to about three minutes. So the role sets the key on both ends in one task, and the tunnel stays up: the next handshake has the key on both ends. Measured: a ping each second through a rotation lost no packet.
  - strongSwan: step 1 writes the PPK on both ends as optional and starts the connection again; step 2 sets `ppk_required = yes` on both ends and starts it again. So no moment exists in which one end requires a PPK that the other end does not have.
  - **`swanctl --rekey --reauth` does not take a new PPK (T):** its new IKE SA has the settings of the old one. The role closes the IKE SA and starts each child again. The tunnel is down for that time (measured: 12 to 15 ms between two containers); the role reports it.
- **The end state of strongSwan is `ppk_required = yes` on both ends.** An optional PPK fails open: a peer with no PPK connects with no protection (T), and an attacker who can forge the authentication can remove the PPK (RFC 8784, section 6).

### Part 3: Prove

- **strongSwan:** `swanctl --list-sas --raw` has `ppk=yes` for the IKE SA (T). The role waits for it on both ends.
- **WireGuard has no runtime field for "this session used the key".** The proof is indirect: this end has a key, and a handshake completed after the change. A peer with another key, or with none, cannot complete it (T). The role keeps traffic on the tunnel and waits for that handshake; it takes up to about two minutes, because WireGuard makes a new handshake when the session is two minutes old. The report says which kind of proof it has.
- The negative test is a test of the project (`tests/e2e/test_vpn_*.py`), not a step of the playbook: a wrong key on one end stops the tunnel.

### Part 4: Rotate

The same playbook with `pqtk_vpn_action=rotate`. It makes a new key, changes both ends as in Part 2, and keeps the earlier Vault file as `<file>.previous`. WireGuard: no interruption (T). strongSwan: the connection starts again two times (T).

### The rollback

Before the first change, the role saves the state on each end and starts a systemd timer there. The timer restores the state if the proof does not come in time, also when the controller cannot reach that end any more. A failure at a step restores both ends at once.
The time is `pqtk_vpn_confirm_seconds`: 240 for WireGuard (a handshake with the new key can take about two minutes) and 60 for strongSwan.

### Protocols in version 1

WireGuard, IKEv2 with strongSwan, and OpenVPN with `tls-crypt-v2` (user decision, 2026-12-06: full support).

### OpenVPN

`tls-crypt-v2` works in another way than the two other protocols: it encrypts the control channel with a static key per client, so a recorder sees no key exchange. The session keys do not depend on the key. The docs and the assess report say so.

Facts (T, 2026-12-06, OpenVPN 2.6.14, nine cases with a real tunnel):
- It fails closed in each direction. A client with no key against a server with `tls-crypt-v2`: no connection ("could not determine wrapping"). A client key of another server key: "client key authentication error". A client with a key against a server with none: no connection. The same holds with `force-cookie`, and with `tls-crypt` and `tls-crypt-v2` together on the server.
- A second client key of the same server key connects. The server has no list of client keys.
- OpenVPN has no runtime field for the key. The proof is indirect: both configs name a key, and the client printed "Initialization Sequence Completed" after the restart.
- A ping to the tunnel address of the server is not a valid check in the test rig: it gets an answer with no tunnel. The tests bind the ping to `tun0`.

Design:
- One server and one client per run (`openvpn-server@<name>`, `openvpn-client@<name>`). A new server key cuts each other client of the server.
- OpenVPN makes both keys (`--genkey tls-crypt-v2-server`, `--genkey tls-crypt-v2-client`) in a directory in memory on the server host. The Vault file holds both, with a divider line. The server key file is on the server only, and the client key file on the client only.
- Both units start again in one task. The tunnel is down for that time.
- A rotation makes a new server key and a new client key, because a client key stays valid as long as its server key does (T: the earlier client key does not connect after a rotation).
- The role stops on a config with `tls-crypt` or `tls-auth`: a client cannot have `tls-crypt` and `tls-crypt-v2` at one time, and the move of a fleet from one shared key needs its own plan.

## Requirements

- **VPN-R1** The assess playbook reports, per tunnel and peer, whether a PSK is configured, with no key material in the output or in the report files.
- **VPN-R2** The tool generates a 256-bit PSK with the VPN tool's own generator, or from the OS random source where the VPN tool has none.
- **VPN-R3** The role applies a PSK to both ends of a WireGuard tunnel and of a strongSwan IKEv2 tunnel, and `tls-crypt-v2` keys to both ends of an OpenVPN tunnel.
- **VPN-R4** No PSK appears in a log, a diff, a process argument list, or a world-readable file. Key files have mode 0600.
- **VPN-R5** The tool proves from runtime state that a session uses the PSK, or reports that it cannot prove it.
- **VPN-R6** A mismatched PSK makes the tunnel fail. A test shows it for each protocol.
- **VPN-R7** The rotate playbook replaces the PSK on both ends and reports the interruption, if any.
- **VPN-R8** The role rolls back to the earlier config on each end when the proof does not come within a set time (default: 240 seconds for WireGuard, 60 for strongSwan; changed 2026-12-06 from one default of 60, because a WireGuard handshake with the new key can take two minutes).
- **VPN-R9** `--check` mode reports every planned change and makes none.
- **VPN-R10** The docs state that a PSK does not protect peer authentication, and that a leaked PSK removes the added protection.
- **VPN-R11** The end state of a strongSwan connection is `ppk_required = yes` on both ends. The assess report names a PPK that is not required as a finding.
- **VPN-R12** The key is on the controller only in memory and in a file that Ansible Vault encrypts. A second run reads that file and changes nothing.
- **VPN-R13** The role reports the kind of its proof: `ppk=yes` for strongSwan, a handshake after the change for WireGuard, a completed connection after the restart for OpenVPN.
- **VPN-R14** The OpenVPN role sets `tls-crypt-v2` keys on one server and one client. A rotation makes a new server key, so the earlier client key does not connect. A test shows it.
- **VPN-R15** The docs and the assess report say that `tls-crypt-v2` hides the key exchange and does not go into the session keys.
- **VPN-R18** The WireGuard role covers an interface of systemd-networkd: the key file is beside the `.netdev` file with mode 0640 and the group `systemd-network`, and one `PresharedKeyFile=` line is in the `[WireGuardPeer]` section of the peer. The role sets the key of the running interface on both ends, as for `wg-quick`. A test restarts both hosts and finds the key. The role stops on an interface that neither `wg-quick` nor systemd-networkd manages.
- **VPN-R17** The assess report names each child of a strongSwan connection that has no trap or drop policy: its traffic goes in clear while the tunnel is down. A test shows the finding and the fact.
- **VPN-R16** The automatic revert of each end survives a restart of that host in its window (the helper of spec 07, SSH-R29). A test restarts one end in the window.

## Security requirements

- The project writes no cryptographic code. It configures settings that the VPN software already has.
- The PSK never leaves the secret store except to the two peers.
- The rollback is the main safety control for remote hosts: a broken tunnel can cut the operator's own access. Test it in every scenario.
- Run `crypto-change-review` on every change.

## Validation

- **Each ping of a test and of the role is bound to the tunnel interface (`ping -I`).** In the test rig, a plain ping to a tunnel address gets an answer from the gateway of the Docker network when no tunnel is up (T, 2026-12-06; found two times).
- The pytest harness (user decision, 2026-12-05; no Molecule) with two systemd containers per protocol (`tools/vpn-host`): assess, apply, prove, mismatch, rotate, rollback. The containers share the kernel of the Docker machine: the WireGuard and IPsec code is that kernel's, not a distribution's.
- Each scenario passes traffic through the tunnel before and after the change.
- A capture of the handshake confirms that no key material is sent in clear. (The scenario asserts on the protocol's own status output; the capture is a manual cross-check before the first release.)

## Upstream plan

- Contribute PSK and rotation support to an existing Ansible role, if one is maintained.
- Record the PQ key exchange status of each VPN project, and report documentation gaps.

## Open questions

1. Answered 2026-12-06 (P): the maintained WireGuard role has no pre-shared key management. See "Existing work".
2. Answered 2026-12-06 (user): OpenVPN is in version 1, with full support for `tls-crypt-v2`, after its fact tests.
3. Answered 2026-12-06 (user): Ansible Vault first. Other stores come later.
4. Answered 2026-12-06: no VPN mode in `pqtk-probe`. A pre-shared key is not visible from outside (T: the handshake fails or completes; nothing names the key).
5. Should the spec cover cloud VPN gateways (AWS, Google Cloud, Azure) through Terraform examples?
6. Answered 2026-12-06 (user), built (VPN-R17). Facts (T): with `start_action = trap`, `swanctl --list-pols` lists the child, and a packet with no tunnel is held and starts a new one; with no such policy the list is empty, and a ping passes with no ESP state.
7. Answered 2026-12-06 (user), built: interfaces of systemd-networkd (VPN-R18). Facts (T, systemd 257): `networkctl reload` gives no new key to an interface that is up; systemd-networkd reads `PresharedKeyFile=` when it makes the interface at the start of the host. NetworkManager is not covered.
8. Answered 2026-12-06 (user), built: the revert survives a restart of the host (VPN-R16).
10. After the revert timers of a strongSwan connection, both ends start the connection at the same moment, and two IKE SAs can stay (T, 2026-12-06, seen in one of two runs). Each one has the PPK and traffic passes. Should only one end start it?
9. An OpenVPN server with many clients: how does a fleet move to `tls-crypt-v2` with no outage for each client? The server can hold `tls-crypt` and `tls-crypt-v2` together (T), so a fleet with a shared key has a path; a fleet with no key has none on one port.

## Facts to verify

Items 1, 2, 3, and 5 (strongSwan) are done: `plans/vpn-psk.md`, section 2, has each fact with its level. Still open:

5. The PQ key exchange status of WireGuard (none in the protocol; P), Libreswan, and OpenVPN. strongSwan 6.0.0 has ML-KEM (P); not tested.
6. A primary source of NSA or NIST for the 256-bit size. RFC 8784 gives "at least 256 bits of entropy" (P). The project does not fetch NSA pages.
