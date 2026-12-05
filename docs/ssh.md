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

`predicted_kex_class` is `hybrid` or `classical`.
`host_key_classes` gives each host key algorithm of the server a class: `hybrid`, `classical`, or `unknown`.
`host_key_pq_offered` is `true` when the server offers a host key algorithm of the class `hybrid`. It says what the server offers, not which key a client uses.
See [The probe](probe.md#ssh-what-does-this-ssh-server-offer).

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
| `pq-required` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and newer hybrid algorithms only. The default. |
| `compat` | Hybrid algorithms first, then the existing classical list. An explicit choice for old clients. |

A classical key exchange has no protection against an attack on classical key exchange. The report names such a connection as not protected.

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

Host keys and user keys are signature keys. An attacker who can attack a classical signature algorithm can impersonate a host or a user. A larger classical key is not a fix.
This part finds the classical keys and rotates them.

| Key | What the tool does |
|---|---|
| Host keys | It generates a new key of the target type on the host. It publishes the key with `UpdateHostKeys`, so clients learn it. It keeps the old key for a window, then removes it. |
| User keys | It lists each key with type, size, file, owner, and last use when the logs permit. Rotation needs the user, so the tool gives instructions and tracks progress. |

**The target key type** is one setting. The default is `ssh-mldsa44-ed25519`, where the server and every client have OpenSSH 10.6 or later.

- `ssh-mldsa44-ed25519` is a composite of ML-DSA-44 and Ed25519. Its protection comes from the ML-DSA part.
  The type was experimental in OpenSSH 10.4. OpenSSH 10.6 enabled it. Make a key with `ssh-keygen -t mldsa44-ed25519`. A key from the 10.4 form must be made again.
- The role adds this host key and keeps a classical host key for older clients. A client that uses the classical key has no protection against a forged host key, and the report says so.
- The classical types have preference in the default lists of OpenSSH 10.6. Under `pq-required`, the role puts `ssh-mldsa44-ed25519` first in `HostKeyAlgorithms`, on the server and in the generated client config.
- **Where OpenSSH is older than 10.6,** no PQ signature key type exists. The role reports that as a finding with no fix on that version.
  RSA 3072 or ECDSA P-384 is a compatibility choice there. It is not a safe state.
- OpenSSH has no pure ML-DSA key type and no SLH-DSA key type.

<!-- TODO: say which classical host key type stays for old clients: RSA 3072 or ECDSA P-384. It is a compatibility question only (specs/07-ssh-hardening.md, open question 2). -->
<!-- The name and status of the OpenSSH ML-DSA key type are confirmed: `ssh-mldsa44-ed25519`, from the official release notes (specs/07-ssh-hardening.md, open question 1; specs/00-context.md section 4.5). The project has not tested a handshake with this host key type. -->

**Every classical key type has the same standing.** The report gives each key a class: `hybrid` for `ssh-mldsa44-ed25519`, `classical` for every other type.
It does not rank Ed25519 below RSA 3072 or ECDSA P-384. It also marks a key that is weak against the attacks of today (for example RSA below 3072 bits) as `weak`.

## Part 4: Client configuration

A generated `ssh_config` fragment for workstations and CI runners, with the same profiles. The default profile is `pq-required`.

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
- A PQ signature key type needs OpenSSH 10.6 or later on the server and on every client. An older version has no fix for a forged host key or user key.
- The project has not tested a handshake with the `ssh-mldsa44-ed25519` host key type.
- The tool never reads or sends a private user key. A new host private key is made on the host and never leaves it.
- `pqtk-probe ssh` predicts the result for a default OpenSSH 10.3 client. Another client can negotiate another algorithm.
