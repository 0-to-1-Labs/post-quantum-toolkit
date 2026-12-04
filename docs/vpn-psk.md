# VPN pre-shared keys: `pqtk-vpn`

<!-- TODO: every protocol statement on this page is "reported" in specs/12-vpn-psk.md. Confirm each one against the spec's "Facts to verify" list before this page is published. -->

Site-to-site and remote-access VPN tunnels carry internal traffic for years. In most deployments their key exchange is classical.
A full move to a PQ key exchange needs new software on both ends. A pre-shared key (PSK) needs one config change per peer.

Several VPN protocols can mix a PSK into the session key. Then the tunnel stays confidential if the classical key exchange fails, as long as the PSK stays secret.

`pqtk-vpn` adds a 256-bit PSK to a tunnel that you already have, proves that both ends use it, and rotates it.

## Protocols

| Protocol | Software | The setting |
|---|---|---|
| WireGuard | WireGuard | `PresharedKey`, per peer |
| IKEv2 | strongSwan | A post-quantum pre-shared key (PPK), RFC 8784 |

<!-- TODO: add OpenVPN only after its fact check. It is not known whether `tls-crypt` protects the data channel keys against a broken key exchange. -->

## The four steps

```mermaid
flowchart LR
    a["1. Assess<br/>pqtk-vpn assess"] --> b["2. Generate and apply<br/>pqtk-vpn psk generate<br/>Ansible role"]
    b --> c["3. Prove<br/>runtime state,<br/>negative test"]
    c --> d["4. Rotate<br/>on a schedule"]
    d --> c
```

### 1. Assess

```
pqtk-vpn assess
```

The command reads the local config and the runtime state. Per tunnel and per peer it reports the protocol, the software version, whether a PSK is configured, the key exchange algorithms, and the cipher.
It runs read-only status commands. It prints no key material.

### 2. Generate and apply

```
pqtk-vpn psk generate
```

The command makes a 256-bit key. It uses the VPN tool's own generator where one exists (`wg genpsk`), and the random source of the operating system where none exists.

An Ansible role adds the PSK to both ends of a tunnel. The secret comes from Ansible Vault or a lookup in your secret store.
It never appears in a playbook, a log, a diff, or a process argument list. Key files have mode 0600.

The role rolls back to the earlier config when the tunnel does not come up in a set time. The default is 60 seconds.
`--check` mode reports every change and makes none.

### 3. Prove

A PSK on one end only can fail open or fail closed. That depends on the protocol. So the tool proves the result:

1. It shows from the runtime state that the session uses the PSK, where the VPN tool exposes that.
2. On request, it runs a negative test in a test tunnel: it changes the PSK on one end and confirms that the tunnel does not come up.

If a protocol gives no way to prove that the PSK is in use, the tool says so. It does not report "protected" from the config alone.

### 4. Rotate

A playbook replaces the PSK on both ends. It keeps the tunnel up where the protocol permits two keys at the same time.
Where the protocol does not, the playbook states the interruption that you must expect.

## Limits

- **A PSK protects confidentiality only.** Peer authentication stays classical.
- **A leaked PSK removes the added protection.** Keep it in a secret store. The PSK never leaves the store except to the two peers.
- The toolkit does not add a PQ key exchange to a VPN protocol, and it does not change a protocol.
- Hosted VPN services and mesh products are not covered.
- A broken tunnel can cut your own access to a remote host. The rollback is the main safety control; do not turn it off.
