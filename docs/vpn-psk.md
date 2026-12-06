# VPN pre-shared keys

Site-to-site and remote-access VPN tunnels carry internal traffic for years. In most deployments their key exchange is classical.
A full move to a PQ key exchange needs new software on both ends. A pre-shared key (PSK) needs one config change per end.

WireGuard and IKEv2 can mix a PSK into the session keys. Then a recorded session stays secret if the classical key exchange fails, as long as the PSK stays secret.

This part of the toolkit is a set of Ansible playbooks. They add a 256-bit PSK to a tunnel that you already have, prove that both ends use it, and replace it later.

## Protocols

| Protocol | Software | The setting | State |
|---|---|---|---|
| WireGuard | WireGuard with `wg-quick` or systemd-networkd | `PresharedKey`, per peer | Built and tested |
| IKEv2 | strongSwan with swanctl | A post-quantum pre-shared key (PPK), RFC 8784 | Built and tested with strongSwan 6.0.1 |
| OpenVPN | OpenVPN 2.6, one server and one client | `tls-crypt-v2` | Built and tested with OpenVPN 2.6.14. It works in another way: see "OpenVPN" below. |

## The steps

```mermaid
flowchart LR
    a["1. Assess<br/>vpn-assess.yml"] --> b["2. Apply<br/>vpn-psk-&lt;protocol&gt;.yml"]
    b --> c["3. Prove<br/>runtime state"]
    c --> d["4. Rotate<br/>pqtk_vpn_action=rotate"]
    d --> c
```

### 1. Assess

```
ansible-playbook -i inventory ansible/vpn-assess.yml
```

The playbook changes nothing, and it reads no key. It writes `pqtk-vpn-report.json` and `pqtk-vpn-report.txt`:

```
host  protocol                 tunnel        key set  in use (proof)  key exchange  cipher
----  -----------------------  ------------  -------  --------------  ------------  -----------------
sa    strongSwan 6.0.1         site          NO       no key          ECP_256       AES_CBC
wa    WireGuard v1.0.20210914  wg0 vdQUCwEN  NO       no key          Curve25519    ChaCha20-Poly1305
```

A WireGuard row is one peer of one interface. A strongSwan row is one connection.

### 2. Apply

The two ends of the tunnel are the two hosts of the playbook.

```
ansible-playbook -i inventory ansible/vpn-psk-wireguard.yml \
  -e pqtk_vpn_a=host1 -e pqtk_vpn_b=host2 -e pqtk_vpn_interface=wg0 \
  -e pqtk_vpn_vault_password_file=vault-password.txt

ansible-playbook -i inventory ansible/vpn-psk-strongswan.yml \
  -e pqtk_vpn_a=host1 -e pqtk_vpn_b=host2 -e pqtk_vpn_connection=site \
  -e pqtk_vpn_vault_password_file=vault-password.txt

ansible-playbook -i inventory ansible/vpn-psk-openvpn.yml \
  -e pqtk_vpn_a=server-host -e pqtk_vpn_b=client-host \
  -e pqtk_vpn_server_config=site -e pqtk_vpn_client_config=site \
  -e pqtk_vpn_vault_password_file=vault-password.txt
```

**The key.** For WireGuard, `wg genpsk` makes it on the first host. strongSwan has no such command, so the key is 32 bytes from the random source of the first host. The toolkit has no key code of its own.

**Where the key is.**

- On the controller: in memory during the run, and in a file that Ansible Vault encrypts, `pqtk-vpn-keys/<tunnel>.vault`. The playbook encrypts the key before it writes the file. `pqtk_vpn_vault_password_file` is a file with your Vault password. Keep the Vault file: a second run reads the key from it.
- On each end: in one file. WireGuard with `wg-quick`: `/etc/wireguard/pqtk-<interface>-<...>.psk` with mode 0600, and one `PostUp` line in the conf file that loads it. WireGuard with systemd-networkd: the file is in `/etc/systemd/network/` with mode 0640 for the group `systemd-network`, and the `.netdev` file names it. strongSwan: `/etc/swanctl/conf.d/pqtk-ppk-<connection>.conf`.
- Nowhere else. The key is in no playbook output, no log, and no report. A test searches for it.

**What happens to the tunnel.**

| Protocol | During the change |
|---|---|
| WireGuard | The tunnel stays up. Both ends get the key in one step, and the next handshake uses it. Measured: a ping each second through a key change lost no packet. |
| strongSwan | The connection starts again two times: first with the PPK as optional, then with the PPK as required. Each time took 12 to 15 ms between two test hosts. The playbook reports the time. |
| OpenVPN | The tunnel is down while the server unit and the client unit start again: a few seconds. Each other client of that server loses its connection for good, because the server key is new. |

Why two steps for strongSwan: with the PPK as optional on both ends first, no moment exists in which one end requires a key that the other end does not have yet.
Why "required" at the end: an optional PPK fails open. Tested: a peer with no PPK then connects with no protection. RFC 8784 also says that an attacker who can forge the authentication can remove an optional PPK.

`--check` reports the change and makes none.

### 3. Prove

The playbook does not report "protected" from a config file. It waits for a proof from the runtime state of both ends.

| Protocol | The proof |
|---|---|
| strongSwan | `swanctl --list-sas --raw` has `ppk=yes` for the IKE SA. |
| WireGuard | WireGuard has no such field. The proof is indirect: this end has a key, and a handshake completed after the change. A peer with another key, or with none, cannot complete a handshake (tested). |
| OpenVPN | OpenVPN has no such field. The proof is indirect in the same way: both configs name a key, and the client completed its connection after the restart. A client with no key, or with a key of another server key, does not connect (tested). |

The WireGuard proof takes up to about two minutes: WireGuard makes a new handshake when the session is two minutes old. The playbook keeps traffic on the tunnel and waits.

**The rollback.** Before the first change, each end saves its state and starts a timer. If the proof does not come in time, the timer restores the state on that end, also when the controller cannot reach it any more.
The time is `pqtk_vpn_confirm_seconds`: 240 seconds for WireGuard, and 60 for strongSwan and OpenVPN. The timer is on the disk of the host with a fixed time. It survives a restart: after a restart in the window, the old state comes back at that time, or at once when the time passed while the host was down.

To go back by hand: run the script `revert-...sh` in `/var/lib/pqtk-vpn/` on both ends, with `sudo sh`.

### 4. Rotate

```
ansible-playbook -i inventory ansible/vpn-psk-wireguard.yml ... -e pqtk_vpn_action=rotate
```

The playbook makes a new key, changes both ends as in step 2, and proves the result. The earlier Vault file stays as `<file>.previous`.

## What a wrong key does

Tested with real tunnels:

| Case | WireGuard | strongSwan |
|---|---|---|
| The key on one end only | The session from before lives on for up to about three minutes. Then no handshake completes, and no traffic passes. | With `ppk_required = yes`: no tunnel ("PPK required but peer does not support PPK"). With an optional PPK: the tunnel comes up with no PPK. |
| Another key on each end | The same: no handshake. | No tunnel: `AUTHENTICATION_FAILED`. |

## Limits

- **A PSK protects the secrecy of a recorded session only.** The authentication of a peer stays classical: an attacker who can forge it can act as a peer in a live connection.
- **A leaked PSK removes the added protection.** Each copy counts: the two ends, the Vault file, and its backups.
- **IKEv2:** the PPK protects the IPsec keys and later IKE SAs. It does not protect the first IKE SA of a connection (RFC 8784).
- **WireGuard:** an interface of `wg-quick` or of systemd-networkd. An interface of NetworkManager is not covered; the role stops there. It also stops on a config that has a `PresharedKey` line of its own.
- **Never run `wg show <interface> preshared-keys` or `wg show <interface> dump` in a log or a ticket.** Both print the key. `wg show <interface>` prints `(hidden)`.
- With no tunnel and no trap or drop policy, traffic between two strongSwan hosts goes in clear (tested in transport mode). A PPK does not change that. The assess report names each child with no such policy; `start_action = trap` for the child fixes it.
- The tests use containers. The WireGuard and IPsec code is the kernel of the test machine, not of a distribution.
- A broken tunnel can cut your own access to a remote host. The rollback timer is the safety control; do not turn it off.
- The toolkit adds no PQ key exchange to a VPN protocol. strongSwan 6.0 has ML-KEM (from its release notes; not tested here). WireGuard has none in its protocol.
- Hosted VPN services and mesh products are not covered.

## OpenVPN

OpenVPN has no setting that mixes a pre-shared key into the session keys. It has `tls-crypt-v2`: each client has its own static key, and the control channel is encrypted and authenticated with it from the first packet.
The TLS key exchange is inside that channel. So a recorder sees no key exchange to attack later, as long as the key files stay secret.

The OpenVPN 2.6 man page says of this mechanism: "poor-man's post-quantum security, against attackers who will never know the pre-shared key (i.e. no forward secrecy)".

What that means for you:

- **It hides the key exchange; it does not strengthen it.** With the key of WireGuard or the PPK of IKEv2, the session keys depend on the pre-shared key. Here they do not. An attacker who has the recording and later gets the client key file or the server key file can attack the classical key exchange.
- **It fails closed.** Tested with OpenVPN 2.6.14: a client with no key, a client with a key of another server key, and a client with a key against a server with none do not connect.
- **So both ends change together.** The playbook writes a new server key and a new client key, and starts both units again. The tunnel is down for a few seconds.
- **The playbook is for a server with one client.** A new server key cuts each other client of that server. A server with many clients needs a plan of its own; the playbook does not make it.
- **A rotation makes a new server key also.** OpenVPN has no list of client keys on the server: a client key stays valid as long as its server key does. Tested: after a rotation, the earlier client key does not connect.
- The role stops on a config that has `tls-crypt` or `tls-auth`. It does not plan the move of a fleet from one shared key.

The Vault file of an OpenVPN tunnel holds both keys.
