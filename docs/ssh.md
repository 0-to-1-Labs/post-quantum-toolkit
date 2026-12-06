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

- The key exchange list of the SSH client of the host, and whether it has a hybrid algorithm.

It also runs `pqtk-probe ssh` from the controller as an outside check. It writes a fleet report as JSON and as a table.
The assess playbook changes nothing. It needs no Python on the host, so it reports a host that is too old for Ansible modules also.

```
ansible-playbook -i inventory ansible/ssh-assess.yml
```

The controller needs `pqtk-probe` in its `PATH`. The report files are `pqtk-ssh-report.json` and `pqtk-ssh-report.txt`, in the current directory.

```
host      OpenSSH  server kex       probe      client hybrid  host keys    user keys    role
--------  -------  ---------------  ---------  -------------  -----------  -----------  -------
al2       7.4      classical        classical  no             3, 0 hybrid  1, 0 hybrid  stops
debian13  10.0     hybrid first     hybrid     yes            3, 0 hybrid  1, 0 hybrid  can run
rocky9    9.9      classical        classical  no             3, 0 hybrid  1, 0 hybrid  can run
```

**Read the column `client hybrid` before you harden.** A client with no hybrid algorithm cannot connect to a server with the profile `pq-required`.
Tested: the default SSH clients of Rocky Linux 9 and Amazon Linux 2023 have none, because the system crypto policy removes them. OpenSSH 7.4 has none.
The lockout protection of Part 2 tests the connection of the Ansible controller only. It cannot know your other clients.

## Part 2: Harden the key exchange

A role sets `KexAlgorithms` of the server in one place. It leaves the main `sshd_config` unchanged.

```
ansible-playbook -i inventory ansible/ssh-harden.yml                        # pq-required
ansible-playbook -i inventory ansible/ssh-harden.yml -e pqtk_profile=compat
```

| Distribution | Where the role writes |
|---|---|
| Debian, Ubuntu | One drop-in file, `/etc/ssh/sshd_config.d/10-pqtk-kex.conf`. |
| RHEL family, Amazon Linux 2023 | One module of the system crypto policy, `PQTK-SSH`, for the OpenSSH server only. The SSH client of the host and the TLS settings stay as they were. |

On the RHEL family, `sshd` takes its algorithms from the system crypto policy. In release 9 the policy `DEFAULT` removes each hybrid algorithm, so a plain OpenSSH 9.9 there negotiates a classical key exchange until you change it.

| Profile | `KexAlgorithms` |
|---|---|
| `pq-required` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and newer hybrid algorithms only. The default. |
| `compat` | Hybrid algorithms first, then the existing classical list. An explicit choice for old clients. |

A classical key exchange has no protection against an attack on classical key exchange. The report names such a connection as not protected.

The role writes only algorithms that the installed OpenSSH knows. It asks the binary; it has no table of versions.
It supports OpenSSH 8.9 and later. On an older version, it reports the reason and changes nothing on that host. Amazon Linux 2 (OpenSSH 7.4) is such a host.
It also changes nothing on a host in FIPS mode, and on a host with no systemd service for `sshd`.

The list under `pq-required`, tested per distribution:

| Distribution | OpenSSH | The server offers |
|---|---|---|
| Ubuntu 22.04, Ubuntu 24.04 | 8.9, 9.6 | `sntrup761x25519-sha512@openssh.com` |
| Debian 13 | 10.0 | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` |
| Rocky Linux 9, Amazon Linux 2023 | 9.9 | `mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com` |
| AlmaLinux 10 | 9.9 | `mlkem768x25519-sha256` |

Two servers of this table have no common algorithm with some clients. An Ubuntu 22.04 or 24.04 client has `sntrup761` only, and the crypto policy of release 10 has no `sntrup761`: that client cannot connect to an AlmaLinux 10 server under `pq-required` (tested with Ubuntu 24.04).

### Lockout protection

A wrong `sshd` config can lock you out of a host. The role protects against that in four steps:

```mermaid
sequenceDiagram
    participant A as Ansible controller
    participant H as Host
    A->>H: Save the old state and schedule an automatic revert
    A->>H: Write the change (the running sshd keeps the old config)
    A->>H: Validate with sshd -t, and check the list from sshd -T
    A->>H: Start a second sshd on a temporary port
    A->>H: Log in to the temporary port
    Note over A,H: Only after that login succeeds
    A->>H: Reload the main service
    A->>H: Log in again on the main port
    alt The new login succeeds
        A->>H: Cancel the revert
    else No login in the set time
        H->>H: The timer restores the old config
    end
```

The automatic revert is a systemd timer. The default time is 5 minutes (`pqtk_ssh_revert_seconds`).
The temporary port is 22022 (`pqtk_ssh_test_port`). The controller must reach it; if a firewall blocks it, the role stops and changes nothing.
If a step fails, the role restores the old state at once and says which step failed.
The timer does not survive a restart of the host. Do not restart a host while the role runs on it.

To go back by hand at a later time, run the script that the role left on the host:

```
sudo sh /var/lib/pqtk-ssh/revert.sh
```

What the tests cover: systemd containers of Ubuntu 22.04 and 24.04, Debian 13, Rocky Linux 9, Amazon Linux 2023, and AlmaLinux 10.
A container is not a real host. SELinux, a cloud agent, and a host firewall are not in the tests. Try the role on one host of each kind first.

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

The classical host key that stays for older clients is a new RSA 3072 key. It is a compatibility choice only.

Parts 3 and 4 are not built yet. Parts 1 and 2 are.

<!-- The name and status of the OpenSSH ML-DSA key type are confirmed: `ssh-mldsa44-ed25519`, from the official release notes (specs/07-ssh-hardening.md, open question 1; specs/00-context.md section 4.5). The project has not tested a handshake with this host key type. -->

**Every classical key type has the same standing.** The report gives each key a class: `hybrid` for `ssh-mldsa44-ed25519`, `classical` for every other type.
It does not rank Ed25519 below RSA 3072 or ECDSA P-384. It also marks a key that is weak against the attacks of today (for example RSA below 3072 bits) as `weak`.

## Part 4: Client configuration

A generated `ssh_config` fragment for workstations and CI runners, with the same profiles. The default profile is `pq-required`.

## Check mode

Each playbook supports `--check`. It reports every change and makes none.

```
ansible-playbook -i inventory ansible/ssh-harden.yml --check
```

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
