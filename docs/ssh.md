# SSH hardening and key rotation

SSH carries administrative access to almost every server. A recorded SSH session holds commands, secrets, and data.
Modern OpenSSH negotiates a hybrid key exchange by default. Old servers, old clients, and hand-edited configs do not.

This part of the toolkit is a set of Ansible playbooks and roles for OpenSSH. It has four parts.

## What OpenSSH negotiates

Tested with a default OpenSSH 10.3 client:

| Server | The server list starts with | The client negotiates |
|---|---|---|
| OpenSSH 8.8 | `curve25519-sha256` (no hybrid algorithm) | `curve25519-sha256` (classical) |
| OpenSSH 9.9 | `sntrup761x25519-sha512`, then `mlkem768x25519-sha256` | `mlkem768x25519-sha256` (hybrid) |
| OpenSSH 10.3 | `mlkem768x25519-sha256` | `mlkem768x25519-sha256` (hybrid) |

In SSH, the client's order decides, not the server's. So the server config and the client config both matter.

Check one server from outside:

```
pqtk-probe ssh example.com:22
```

`predicted_kex_class` is `hybrid` or `classical`. See [The probe](probe.md#ssh-what-does-this-ssh-server-offer).

## Part 1: Assess

A playbook collects, per host:

- The OpenSSH version.
- The effective `KexAlgorithms`, `HostKeyAlgorithms`, and `PubkeyAcceptedAlgorithms`.
- The host key types and sizes.
- The key types in every `authorized_keys` file.

It also runs `pqtk-probe ssh` from the controller as an outside check. It writes a fleet report as JSON and as a table.
The assess playbook changes nothing.

## Part 2: Harden the key exchange

A role writes one drop-in file in `/etc/ssh/sshd_config.d/`. It leaves the main `sshd_config` unchanged.

| Profile | `KexAlgorithms` |
|---|---|
| `compat` | Hybrid algorithms first, then the existing classical list. |
| `pq-required` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and newer hybrid algorithms only. |

The role writes only algorithms that the installed OpenSSH version supports.
It supports OpenSSH 8.9 and later. On a version with no hybrid algorithm, it reports and stops.

### Lockout protection

A wrong `sshd` config can lock you out of a host. The role protects against that in four steps:

```mermaid
sequenceDiagram
    participant A as Ansible controller
    participant H as Host
    A->>H: Write the drop-in file
    A->>H: Validate with sshd -t
    A->>H: Start a second sshd on a temporary port
    A->>H: Connect to the temporary port
    Note over A,H: Only after that connection succeeds
    A->>H: Schedule an automatic revert
    A->>H: Apply the config to the main service
    A->>H: Log in again on the main port
    alt The new login succeeds
        A->>H: Cancel the revert
    else No login in the set time
        H->>H: The timer restores the old config
    end
```

The automatic revert is a systemd timer. The default time is 5 minutes.

## Part 3: Key inventory and rotation

If classical signatures fail, an attacker can forge a host key or a user key. This part finds the weak keys and rotates them.

| Key | What the tool does |
|---|---|
| Host keys | It generates a new key of the target type on the host. It publishes the key with `UpdateHostKeys`, so clients learn it. It keeps the old key for a window, then removes it. |
| User keys | It lists each key with type, size, file, owner, and last use when the logs permit. Rotation needs the user, so the tool gives instructions and tracks progress. |

**The target key type** is one setting. The interim choice is RSA 3072 or larger, or ECDSA P-384. This follows the NSA guidance for roots.

<!-- TODO: confirm the default interim host key type: RSA 3072 or ECDSA P-384 (specs/07-ssh-hardening.md, open question 2). -->
<!-- TODO: confirm the name and status of the OpenSSH ML-DSA key type before the docs name it (open question 1). -->

**Ed25519 is "review", not "broken".** The report says so. The evidence against 256-bit curves is an inference, and Ed25519 is the common default.
See [Concepts](concepts.md#what-is-known-and-what-is-not).

## Part 4: Client configuration

A generated `ssh_config` fragment for workstations and CI runners, with the same profiles.

## Check mode

Each playbook supports `--check`. It reports every change and makes none.

<!-- TODO: add the playbook and role names, and one full example command, when they are final. -->

## Special cases

Three cases need their own procedure:

- SSH certificates and a CA.
- Git hosting and CI deploy keys.
- Bastion hosts.

<!-- TODO: write these three procedures from the final implementation (SSH-R13, SSH-R14). -->

## Limits

- OpenSSH only. Dropbear, libssh, and network devices are not covered.
- A hybrid key exchange protects the session. It does not protect the host key or the user key; that is Part 3.
- The tool never reads or sends a private user key. A new host private key is made on the host and never leaves it.
- `pqtk-probe ssh` predicts the result for a default OpenSSH 10.3 client. Another client can negotiate another algorithm.
