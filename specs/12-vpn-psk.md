# 12 — VPN pre-shared keys

Prefix: `VPN`. Language: Python, Ansible. Phase: 2. Depends on: spec 02 (data model and CLI pattern).

Status: draft, written 2026-12-03 from a user decision. **No fact in this spec is verified.** Every protocol statement below is "reported" until the "Facts to verify" list is done.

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

- WireGuard has an optional `PresharedKey` per peer (reported). `wg genpsk` creates one (reported).
- IKEv2 has post-quantum pre-shared keys (PPK) in RFC 8784 (reported). strongSwan and Libreswan implement it (reported; versions not known).
- OpenVPN has `tls-crypt` and `tls-crypt-v2`, which use a pre-shared key for the control channel (reported). Whether this protects the data channel keys against a broken key exchange is **not known**. Verify before any claim.
- Ansible roles for WireGuard and strongSwan exist. **First task:** check whether a maintained role already manages the PSK and its rotation. Contribute there if the gap is small.

## Design

### Part 1: Assess

`pqtk-vpn assess` reads local config and runtime state and reports, per tunnel and per peer:
the protocol, the software version, whether a PSK is configured, the key exchange algorithms, and the cipher.
It reads config files and runs the read-only status commands of each VPN tool. It prints no key material.

### Part 2: Generate and apply

- `pqtk-vpn psk generate` creates a 256-bit key from the operating system random source, through the VPN tool's own command where one exists (`wg genpsk`). The project writes no key generation code of its own beyond a call to the OS random source.
- An Ansible role adds the PSK to both ends of a tunnel. The secret comes from Ansible Vault or a secret-store lookup. It never appears in a playbook, a log, or a diff.
- Order of change, to avoid an outage: the role must know, per protocol, whether a peer with a PSK can talk to a peer without one. Verify this per protocol; it decides whether a rollout needs a short window on both ends at once.

### Part 3: Prove

A PSK that is configured on one end only can fail open or fail closed, depending on the protocol. The tool proves the result:

1. Show from runtime state that the session uses the PSK, where the VPN tool exposes it.
2. Negative test, on request: change the PSK on one end in a test tunnel and confirm that the tunnel does not come up.

If a protocol gives no way to prove that the PSK is in use, the tool says so. It does not report "protected" from config alone.

### Part 4: Rotate

A playbook that replaces the PSK on both ends. It keeps the tunnel up where the protocol allows two keys at once, and it states the expected interruption where it does not.

### Protocols in version 1

WireGuard first, then IKEv2 with strongSwan. OpenVPN only after its fact check.

## Requirements

- **VPN-R1** `assess` reports, per tunnel and peer, whether a PSK is configured, with no key material in the output.
- **VPN-R2** The tool generates a 256-bit PSK with the VPN tool's own generator, or from the OS random source where the VPN tool has none.
- **VPN-R3** The role applies a PSK to both ends of a WireGuard tunnel and of a strongSwan IKEv2 tunnel.
- **VPN-R4** No PSK appears in a log, a diff, a process argument list, or a world-readable file. Key files have mode 0600.
- **VPN-R5** The tool proves from runtime state that a session uses the PSK, or reports that it cannot prove it.
- **VPN-R6** A mismatched PSK makes the tunnel fail. A test shows it for each protocol.
- **VPN-R7** The rotate playbook replaces the PSK on both ends and reports the interruption, if any.
- **VPN-R8** The role rolls back to the earlier config when the tunnel does not come up within a set time (default 60 seconds).
- **VPN-R9** `--check` mode reports every planned change and makes none.
- **VPN-R10** The docs state that a PSK does not protect peer authentication, and that a leaked PSK removes the added protection.

## Security requirements

- The project writes no cryptographic code. It configures settings that the VPN software already has.
- The PSK never leaves the secret store except to the two peers.
- The rollback is the main safety control for remote hosts: a broken tunnel can cut the operator's own access. Test it in every scenario.
- Run `crypto-change-review` on every change.

## Validation

- Molecule scenarios with two containers or VMs per protocol: assess, apply, prove, mismatch, rotate, rollback.
- Each scenario passes traffic through the tunnel before and after the change.
- A capture of the handshake confirms that no key material is sent in clear. (The scenario asserts on the protocol's own status output; the capture is a manual cross-check before the first release.)

## Upstream plan

- Contribute PSK and rotation support to an existing Ansible role, if one is maintained.
- Record the PQ key exchange status of each VPN project, and report documentation gaps.

## Open questions

1. Does a maintained Ansible role already cover WireGuard PSK management and rotation?
2. Is OpenVPN in version 1? It depends on the fact check for `tls-crypt`.
3. Which secret stores come first: Ansible Vault only, or also HashiCorp Vault and cloud secret managers?
4. Should `pqtk-probe` get a VPN mode? Probably not: a PSK is not visible from outside. Decide after the WireGuard fact check.
5. Should the spec cover cloud VPN gateways (AWS, Google Cloud, Azure) through Terraform examples?

## Facts to verify

None of these is verified. Use the `verify-upstream-fact` skill and a real tunnel in containers.

1. WireGuard: the `PresharedKey` setting, its size, how the protocol mixes it into the session key, and what a peer does when only one end has it.
2. WireGuard: how runtime state shows that a PSK is in use (`wg show`).
3. IKEv2 PPK: the RFC number and status, the strongSwan and Libreswan versions that support it, the config syntax, and the behavior when one end lacks the PPK.
4. OpenVPN: what `tls-crypt` and `tls-crypt-v2` protect, and whether either protects session keys against a broken key exchange.
5. The PQ key exchange status of WireGuard, strongSwan, Libreswan, and OpenVPN.
6. The claim that a 256-bit PSK is the right size. Find a primary source (NSA or NIST guidance), not a social media post.
