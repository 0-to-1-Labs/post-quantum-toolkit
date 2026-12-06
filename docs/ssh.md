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
The timer is on the disk of the host with a fixed time. It survives a restart: after a restart in the window, the old state comes back at that time, or at once when the time passed while the host was down.

To go back by hand at a later time, run the script that the role left on the host:

```
sudo sh /var/lib/pqtk-ssh/revert.sh
```

What the tests cover: systemd containers of Ubuntu 22.04 and 24.04, Debian 13, Rocky Linux 9, Amazon Linux 2023, and AlmaLinux 10.
A container is not a real host. SELinux, a cloud agent, and a host firewall are not in the tests. Try the role on one host of each kind first.

## Part 3: Key inventory and rotation

Host keys and user keys are signature keys. An attacker who can attack a classical signature algorithm can impersonate a host or a user. A larger classical key is not a fix.

**Every classical key type has the same standing.** The report gives each key a class: `hybrid` for `ssh-mldsa44-ed25519`, `classical` for every other type.
It does not rank Ed25519 below RSA 3072 or ECDSA P-384. It also marks a key that is weak against the attacks of today (for example RSA below 3072 bits) as `weak`.

### The PQ key type

`ssh-mldsa44-ed25519` is a composite of ML-DSA-44 and Ed25519. Its protection comes from the ML-DSA part.
OpenSSH 10.6 enabled it. Make a key with `ssh-keygen -t mldsa44-ed25519`.

- OpenSSH 10.4 and 10.5 have an experimental form with another name, `ssh-mldsa44-ed25519@openssh.com`. A key of that form must be made again. Ubuntu 26.10 has it (tested).
- Tested releases with the type: Fedora 45 and Debian forky. No long-term release has it today. On an older OpenSSH, no fix exists for a forged host key or user key, and the report says so.
- OpenSSH has no pure ML-DSA key type and no SLH-DSA key type.
- A default 10.6 client still uses a classical host key, because the classical types come first in its list. The client config of Part 4 puts the PQ type first.

### Host keys

The host key role runs only on a host whose OpenSSH knows the PQ type. On each other host it gives the reason and makes no key.
It has two steps, and each step is a run of its own.

```
ansible-playbook -i inventory ansible/ssh-hostkeys.yml                              # step add
ansible-playbook -i inventory ansible/ssh-hostkeys.yml -e pqtk_hostkey_step=remove  # after the window
```

| Step | What it does |
|---|---|
| `add` | It makes an `ssh-mldsa44-ed25519` key and a new RSA 3072 key on the host. `sshd` then serves them together with the old keys. The lockout protection of Part 2 covers the change. |
| `remove` | `sshd` serves the two new keys only, and the role deletes the old key files. The role stops unless the step `add` is 30 days old (`pqtk_hostkey_window_days`), or you set `pqtk_hostkey_force=true`. |

The RSA 3072 key is for clients with no PQ type. It is a compatibility choice only: a client that uses it has no protection against a forged host key.

**The step `remove` can break the trust of a client. Read this before you run it.**

- A client learns the new keys only when it logs in between the two steps. OpenSSH does that by default (`UpdateHostKeys`). Tested: after one login, the client has the new keys, and it connects with no warning after the removal.
- A client that did not log in between the two steps refuses the host after the removal: "Host key verification failed". Tested. The role cannot know such a client, and no revert on the host helps it.
- A client with `UpdateHostKeys no`, or with a `known_hosts` file that a tool manages, does not learn the keys. Give such a client the new public keys by your own means first.

The role writes one file, `/etc/ssh/sshd_config.d/10-pqtk-hostkey.conf`, on each distribution. It does not use the crypto policy of the Red Hat family here: on Fedora 45 the policy writes a wrong name for the type, and `sshd` then refuses its config (tested).

### User keys

The assess playbook lists each key of each `authorized_keys` file: the owner, the file, the type, the size, the class, and the last use.
The last use is the time of the last login with that key in the journal of the host. "No login in the log" is not proof that nobody uses the key: a log has an end.

The playbook writes `pqtk-ssh-user-keys.txt`. It has each key, the numbers per class, and the steps for a user. Only the user can replace a user key, so the tool does not. Run the playbook again to see the progress.

A PQ user key logs in to a default OpenSSH 10.6 server (tested with Debian forky). Fedora 45 refuses it, because its crypto policy does not permit the type; the assess report names such a host.
To permit it there, run the host key playbook with `-e pqtk_ssh_accept_pq_user_keys=true`. The role then adds the type to `PubkeyAcceptedAlgorithms` in its drop-in file, with the same lockout protection. Tested on Fedora 45.

## Part 4: Client configuration

The same profiles for the SSH client. The default profile is `pq-required`: the client then refuses a server with no hybrid key exchange.

For a managed host or a CI runner:

```
ansible-playbook -i inventory ansible/ssh-client.yml
```

For a workstation that Ansible does not manage:

```
pqtk-config ssh-client                    # prints the fragment for the ssh command of this host
pqtk-config ssh-client --profile compat
```

Put the fragment at the top of `~/.ssh/config`. The command writes no file. An example, from OpenSSH 10.3:

```
Host *
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
```

Both ways ask the `ssh` binary which algorithms it knows, so the fragment never names an algorithm that the client refuses.
On OpenSSH 10.6 or later, `pq-required` also puts `ssh-mldsa44-ed25519` first in `HostKeyAlgorithms`. Tested: a Debian forky client then uses the PQ host key of a server that has one.

On the Red Hat family, the role sets the key exchange through a crypto policy module for the OpenSSH client only. `sshd` of the host does not change and does not restart.

A limit on Fedora 45: its client does not use the PQ host key, also with the fragment. The cause is not found.

To make an exception for one server that has no hybrid key exchange, put a block for it before the fragment:

```
Host old-server.example.com
    KexAlgorithms curve25519-sha256
```

A session with that server is not protected.

## Check mode

Each playbook supports `--check`. It reports every change and makes none.

```
ansible-playbook -i inventory ansible/ssh-harden.yml --check
```

## Special cases

The project did not test these three cases. The text is what follows from the tested facts and from the OpenSSH documentation.

### SSH certificates and a CA

With host certificates, a client trusts the CA key and not each host key. Two things follow.

- The CA key is a signature key also. A classical CA key has no protection against a forged certificate. OpenSSH 10.6p2 permits `ssh-mldsa44-ed25519` as a CA signature algorithm (from the release notes).
- A new host key needs a new certificate from your CA before a client trusts it. The host key role does not sign. It stops on a host that has a `HostCertificate` setting, and says why.

Make the new host key, sign it with your CA, and add it with your own tooling. Then the window of the step `remove` is not needed: the clients trust the CA.

### Git hosting and CI deploy keys

- A hosted Git service is a server that you do not control. Check it first: `pqtk-probe ssh HOST:22`. If it has no hybrid key exchange, a client with `pq-required` cannot connect; use the exception block of Part 4 for that host.
- A deploy key is a user key that a CI system holds. The assess report shows it only when its public part is in an `authorized_keys` file of your hosts. Replace it in the settings of the service.

### Bastion hosts

- A session through a bastion (`ProxyJump`) has two key exchanges: one with the bastion and one with the target. Each one needs a hybrid algorithm on both ends.
- The lockout protection logs in to a temporary port (22022) of each host. Through a bastion, the bastion must permit a forward to that port. If it does not, the role stops and changes nothing.
- Harden the hosts behind the bastion first, and the bastion last and alone.

## Limits

- OpenSSH only. Dropbear, libssh, and network devices are not covered.
- A hybrid key exchange protects the session. It does not protect the host key or the user key; that is Part 3.
- A PQ signature key type needs OpenSSH 10.6 or later on the server and on every client. An older version has no fix for a forged host key or user key.
- The tests with the `ssh-mldsa44-ed25519` type use Fedora 45 and Debian forky. Debian forky is a rolling branch.
- On Fedora 45 the crypto policy blocks a PQ user key unless you set `pqtk_ssh_accept_pq_user_keys=true`, and the client does not use a PQ host key.
- The tool never reads or sends a private user key. A new host private key is made on the host and never leaves it.
- `pqtk-probe ssh` predicts the result for a default OpenSSH 10.3 client. Another client can negotiate another algorithm.
