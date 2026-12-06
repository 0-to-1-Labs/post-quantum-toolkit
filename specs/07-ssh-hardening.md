# 07 — SSH hardening and key rotation

Prefix: `SSH`. Language: Ansible, Python. Phase: 2. Depends on: spec 11.

## Problem

SSH carries administrative access to almost every server. Recorded SSH sessions contain commands, secrets, and data.
Modern OpenSSH negotiates a hybrid key exchange by default, but old servers, old clients, and hand-edited configs do not.
Some distributions turn it off: on Rocky Linux 9 and Amazon Linux 2023 the system crypto policy removes each hybrid algorithm from OpenSSH 9.9 (`00-context.md` section 4.5).
Most host and user keys are Ed25519 or ECDSA P-256. If 256-bit curves are weak, those keys are an authentication risk.

## Users

- An administrator of a Linux fleet, from ten hosts to tens of thousands.
- A security team that must report SSH posture.

## Goals

- Every SSH server offers and prefers a hybrid key exchange.
- A fleet can find and rotate weak host keys and user keys with control and rollback.
- No administrator gets locked out.

## Non-goals

- SSH implementations other than OpenSSH in version 1 (Dropbear, libssh, and network devices come later).
- A certificate authority product. The tool works with one if present.
- A new audit engine. Use ssh-audit and `pqtk-probe ssh`.

## Existing work

- ssh-audit reports server and client algorithm support. Version 3.9.0 warns about each key exchange with no PQ part; the development version knows `ssh-mldsa44-ed25519` (P: the change log, read 2026-12-05).
- The `dev-sec` role `ssh_hardening` (collection `devsec.hardening`, Apache-2.0) writes the main `sshd_config`, not a drop-in file. Its newest key exchange list is for OpenSSH 8.5: `sntrup761x25519-sha512@openssh.com`, then two classical algorithms. It has no `mlkem768x25519-sha256` and no `ssh-mldsa44-ed25519` (P: the role files on `master`, read 2026-12-05). The gap is not small: reuse is not possible, and `upstream-gaps.md` records it.
- OpenSSH defaults: `sntrup761x25519-sha512` since 9.0; `mlkem768x25519-sha256` added in 9.9 and default in 10.0.

## Design

### Part 1: Assess

A playbook that collects, per host: OpenSSH version, effective `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,
host key types and sizes, and the key types in every `authorized_keys` file.
It runs `pqtk-probe ssh` from the controller as an outside check. It writes a fleet report.
A shell script collects the facts, so the playbook needs no Python on the host: it reports a host that is too old for Ansible modules also (T: Amazon Linux 2, Python 3.7).

The report also gives the key exchange list of the SSH client of each host (`ssh -G`), and says whether that client has a hybrid algorithm.
Reason (T, 2026-12-05): a client with no hybrid algorithm in its list cannot connect to a `pq-required` server. The default clients of Rocky Linux 9 and Amazon Linux 2023 (by the crypto policy) and of OpenSSH 7.4 are such clients. The default client of OpenSSH 8.9 has `sntrup761x25519-sha512@openssh.com`. The lockout protection of Part 2 tests the controller's connection only, so the report must show the other clients before the role runs.

### Part 2: Key exchange hardening

A role that sets `KexAlgorithms` of the server in one place, by the distribution family:

| Family | Where (user decision, 2026-12-05) |
|---|---|
| Debian, Ubuntu | A drop-in file, `/etc/ssh/sshd_config.d/10-pqtk-kex.conf`. |
| Red Hat family, Amazon Linux 2023 | A module of the system crypto policy, `/etc/crypto-policies/policies/modules/PQTK-SSH.pmod`, with the scope `openssh-server`. The role adds it to the active policy with `update-crypto-policies --set <policy>:PQTK-SSH`. It writes no drop-in file there. |

Facts for the Red Hat family (T, 2026-12-05, Rocky Linux 9, Amazon Linux 2023, AlmaLinux 10):
- A drop-in file works only if its name sorts before `50-redhat.conf`, and it then hides the policy. The module is the vendor's way.
- With the scope `openssh-server`, the module changes the server list only. The SSH client of the host and the TLS back ends (OpenSSL groups) stay as they were.
- The policy language differs by major version: release 9 knows `SNTRUP` and `KEM-ECDH`; release 10 has no `SNTRUP`. The role holds one module text per major version.
- The vendor module `PQ` adds `mlkem768x25519-sha256` in front, but it changes TLS and signatures also, and it keeps the classical algorithms. The role does not use it.
- `update-crypto-policies --set` restarts `sshd` at once through its reload script. The role uses `--no-reload` and does the reload itself, after the check on the temporary port.
- The vendor tool `build-crypto-policies.py` cannot make a candidate list in a safe way: it fails on AlmaLinux 10 with no NSS tools. So the role applies the module with `--no-reload` and checks `sshd -T` before the reload.
- **A limit of release 10:** its policy language has no `sntrup761`, so a `pq-required` server there offers `mlkem768x25519-sha256` only. A client with `sntrup761` only (OpenSSH 9.0 to 9.8, for example Ubuntu 24.04) cannot connect to it.
- A host in FIPS mode: the role reports and stops (version 1). It is not tested; a container cannot enter FIPS mode.

The list by profile:

| Profile | `KexAlgorithms` |
|---|---|
| `compat` | Hybrid algorithms first, then the existing classical list. An explicit choice; the default is `pq-required` (`00-context.md` section 6). The report names a classical key exchange as not protected. |
| `pq-required` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and newer hybrids only. |

The role selects algorithms that the installed OpenSSH supports. It asks the binary (`ssh -Q kex`) and takes each hybrid algorithm of `profiles.toml` that the binary knows; it holds no table of versions. It never writes an algorithm the server rejects.

Lockout protection (the order changed on 2026-12-05: the timer comes first, so it covers each later step):
1. Save the state from before the run, and schedule an automatic revert (a systemd timer).
2. Write the change. The running `sshd` keeps the old config until a reload (T).
3. Validate with `sshd -t`. Read `sshd -T`, and stop unless the effective list fits the profile.
4. Start a second `sshd` on a temporary port with the new config. Log in to it from the controller, and check it with the probe.
5. Reload the main service only after that login succeeds. Log in again with a new connection, check with the probe, and cancel the timer.

A failure at a step restores the state at once, through the connection that Ansible holds open from before the change.
The role stops on a host with no systemd service for `sshd`: no automatic revert is possible there.

The revert restores the state from before the run: it removes the drop-in file, or it sets the earlier crypto policy again, and it reloads `sshd`.
The timer sets `AccuracySec=1s`: the default accuracy of a systemd timer is one minute (T, 2026-12-05).

**The timer survives a restart of the host (user decision, 2026-12-06).** The shared role `pqtk_revert` puts a helper on the host, `/usr/local/lib/pqtk/pqtk-revert-timer.sh`. It writes a service and a timer unit file with a fixed time (`OnCalendar`, `Persistent=true`). The role removes the files after its confirmation; the revert script removes them after its own run, so the timer cannot run a second time. The SSH, VPN (spec 12), and front end (spec 03) roles use the same helper.

### Part 3: Key inventory and rotation

- **Host keys:** generate a new key of the target type, publish it with `UpdateHostKeys` so clients learn it, keep the old key for a window, then remove it.
  The role has two steps, and each one is a run of its own (`pqtk_hostkey_step`):
  - `add` makes an `ssh-mldsa44-ed25519` key and a new RSA 3072 key on the host, and serves them together with the old keys. It uses the lockout protection of Part 2.
  - `remove` serves the two new keys only and deletes the old key files. It stops unless the step `add` is older than the window (default 30 days), or the user forces it.
  - **The removal is the dangerous step (T, 2026-12-06).** A 10.6 client that logged in during the window learns the new keys and connects with no warning after the removal. A client that was away refuses the host ("Host key verification failed"). No revert on the host can find that out.
  - The role runs only where OpenSSH knows `ssh-mldsa44-ed25519` (10.6 or later). On an older host it reports the reason and makes no key (user decision, 2026-12-06): an RSA 3072 key alone gives no protection, and each key change is a risk.
  - The role writes one drop-in file, `10-pqtk-hostkey.conf`, on each family (user decision, 2026-12-06). The crypto policy of Fedora 45 cannot name the type: a module with `MLDSA44-ED25519` writes `ssh-mldsa44-ed25519@openssh.com`, and `sshd -t` then fails (T; UG-21).
  - OpenSSH 10.4 and 10.5 have the experimental name `ssh-mldsa44-ed25519@openssh.com` (T: Ubuntu 26.10 has 10.5p1). The role does not treat it as the type.
- **User keys:** report every weak key with its owner and last use, where logs allow. Rotation of user keys needs the user, so the tool produces instructions and tracks progress.
  The last use is the time of the last "Accepted publickey" line with the key's fingerprint in the journal of the host. "No login in the log" is not proof of no use: a log has an end.
  The assess playbook writes `pqtk-ssh-user-keys.txt`: each key with its last use, the numbers per class, and the steps for a user. A new run shows the progress.
  A PQ user key logs in to a default OpenSSH 10.6 server (T: Debian forky). Fedora 45 refuses it: the crypto policy keeps the type out of `PubkeyAcceptedAlgorithms` (T). The tool does not change that list.
- **Host keys and user keys are signatures.** Under `00-context.md` section 1.6, an attacker who can attack a classical signature can impersonate a host or a user. A larger classical key is not a fix.
- **Target type (changed 2026-12-04):** `ssh-mldsa44-ed25519` where the server and every client have OpenSSH 10.6 or later (`00-context.md` section 4.5). It is a composite of ML-DSA-44 and Ed25519; its protection comes from the ML-DSA part. The role adds this host key and keeps a classical host key for older clients, and the report says that a client that uses the classical key has no protection against a forged host key.
- **Where OpenSSH is older than 10.6:** no PQ signature key type exists. The role reports that as a finding with no fix on that version. A classical key is a compatibility choice there, not a safe state. The target is a setting.
- **The classical host key that stays (user decision, 2026-12-05):** a new RSA 3072 key. The role makes it on the host and removes the other classical host keys after the window. Reason: the widest support in old clients. No OpenSSH release of the tested distributions has the PQ type (T, 2026-12-05); only OpenSSH 10.6 on Alpine edge has it.
- The classical types have preference in the default lists of OpenSSH 10.6. The role puts `ssh-mldsa44-ed25519` first in `HostKeyAlgorithms` (server and the generated client config) when the profile is `pq-required`.

The report gives each key a class: `hybrid` for `ssh-mldsa44-ed25519`, `classical` for every other type. Every classical type has the same standing (changed 2026-12-04): the report does not rank Ed25519 below RSA 3072 or P-384. It marks a key that is weak against the attacks of today (for example RSA below 3072 bits) as `weak` also.

### Part 4: Client configuration

A generated `ssh_config` fragment for workstations and CI runners, with the same profiles (user decision, 2026-12-06: a role, a documented fragment, and a generator command).

- **The role `pqtk_ssh_client`** (playbook `ansible/ssh-client.yml`) for managed hosts. It asks the client binary, as the server role does. Debian and Ubuntu get `/etc/ssh/ssh_config.d/10-pqtk.conf`. The Red Hat family gets a crypto policy module `PQTK-SSH-CLIENT` with the scope `openssh-client` for the key exchange; the server list of the host does not change, and `sshd` does not restart (T).
- **The command `pqtk-config ssh-client`** prints the fragment for the `ssh` binary of the host where it runs. It writes no file.
- Under `pq-required`, the client refuses a server with no hybrid key exchange (T: OpenSSH 7.4 server). On OpenSSH 10.6 the fragment puts `ssh-mldsa44-ed25519` first in `HostKeyAlgorithms`; a Debian forky client then uses the PQ host key (T).
- **A limit:** the Fedora 45 client does not offer the PQ host key type with its system config, also with the fragment (T). The cause is not found (open question 7).

## Requirements

- **SSH-R1** The assess playbook reports the fields listed in Part 1 for each host, as JSON and as a table.
- **SSH-R2** The hardening role leaves the main `sshd_config` unchanged. On Debian and Ubuntu it writes one drop-in file only (changed 2026-12-05; the Red Hat family is SSH-R18).
- **SSH-R3** The role writes only algorithms that the installed version supports.
- **SSH-R4** The role tests the new config on a temporary port before it applies the config.
- **SSH-R5** An automatic revert runs if no new login succeeds within a set time (default 5 minutes).
- **SSH-R6** After hardening, `pqtk-probe ssh` shows a hybrid algorithm as the predicted negotiation.
- **SSH-R7** Host key rotation keeps old and new keys valid together for a configurable window.
- **SSH-R8** The inventory lists every user key with type, size, file, owner, and last use when known.
- **SSH-R9** The target key type is one variable, with a documented default and reason. The default is `ssh-mldsa44-ed25519` where the fleet supports it (changed 2026-12-04).
- **SSH-R10** The role supports OpenSSH 8.9 and later. On an older version, and on a version with no hybrid support, it reports the reason and changes nothing on that host (user decision, 2026-12-05).
- **SSH-R11** The role supports Debian, Ubuntu, the RHEL family, and Amazon Linux 2023 (changed 2026-12-05: Amazon Linux 2 has OpenSSH 7.4, so SSH-R10 covers it).
- **SSH-R12** `--check` mode reports all planned changes and makes none.
- **SSH-R13** The docs cover SSH certificates and a CA, and how rotation differs there.
- **SSH-R14** The docs cover Git hosting, CI deploy keys, and bastion hosts as special cases.
- **SSH-R15** The assess report gives each host key and each user key a class: `hybrid` or `classical`, and marks a key that is weak today. No text calls a classical key safe because of its size.
- **SSH-R16** On OpenSSH 10.6 or later, the role can add an `ssh-mldsa44-ed25519` host key and publish it with `UpdateHostKeys`. A test shows with `ssh -vv` that a 10.6 client uses that host key algorithm.
- **SSH-R17** The default profile of the role and of the client fragment is `pq-required`.
- **SSH-R18** On the Red Hat family and Amazon Linux 2023, the role sets the key exchange with a crypto policy module of the scope `openssh-server`. A test shows that the SSH client list and the OpenSSL back-end file of the host do not change.
- **SSH-R19** The assess report gives the key exchange list of the SSH client of each host, and names each host whose client has no hybrid algorithm.
- **SSH-R20** The automatic revert restores the drop-in state or the earlier crypto policy, and reloads `sshd`. A run with no error leaves no timer and no temporary `sshd`.
- **SSH-R21** The classical host key that the rotation keeps is a new RSA 3072 key, made on the host.
- **SSH-R22** On a host in FIPS mode, the role reports and changes nothing.
- **SSH-R23** The host key role has the steps `add` and `remove`. The step `remove` stops before the end of the window unless the user forces it.
- **SSH-R24** The host key role changes nothing on a host whose OpenSSH has no `ssh-mldsa44-ed25519` type, and says why.
- **SSH-R25** The host key role writes one drop-in file on each distribution family, and no crypto policy change. It stops on a host with a `HostCertificate` setting: it does not sign.
- **SSH-R26** The client role sets the key exchange of the SSH client of a managed host; on the Red Hat family through a policy module of the scope `openssh-client`. A test shows that the server list of the host does not change.
- **SSH-R27** `pqtk-config ssh-client` prints the client fragment for the `ssh` binary of its host, and stops with a reason when that binary has no hybrid algorithm.
- **SSH-R28** The assess playbook writes the user keys with their last use, the numbers per class, and the steps for a user.
- **SSH-R30** With `pqtk_ssh_accept_pq_user_keys=true`, the host key role puts the PQ key type first in `PubkeyAcceptedAlgorithms`, in the same drop-in file. The option is off by default. The assess report names a host that knows the type and refuses it for a user login. A test logs in with a PQ user key on Fedora 45.
- **SSH-R29** The automatic revert survives a restart of the host in its window. After the confirmation or the revert, no unit file of the timer is left. A test restarts a host in the window.

## Security requirements

- The tool never reads or transmits a private user key.
- New host private keys are generated on the host and never leave it.
- The revert timer is the main safety control. Test it in every scenario.

## Validation

- The pytest harness runs `ansible-playbook` against systemd containers (user decision, 2026-12-05; no Molecule): Ubuntu 22.04 (OpenSSH 8.9), Ubuntu 24.04 (9.6), Debian 13 (10.0), Rocky Linux 9 and Amazon Linux 2023 (9.9, with a crypto policy), and Amazon Linux 2 (7.4, for SSH-R10).
- The host key tests use Fedora 45 (OpenSSH 10.6p1) and Debian forky (10.6p2), pinned by digest. Forky is a rolling branch.
- The containers are privileged, because systemd needs it (T, 2026-12-05). A container is not a real host: PAM, SELinux, and a cloud agent are not covered, and the docs say so.
- A forced-lockout scenario proves the automatic revert.
- Each scenario asserts the result with `pqtk-probe ssh` and with a real `ssh -vv` client.

## Upstream plan

- Contribute PQ profiles to `dev-sec/ssh-hardening` and PQ checks to ssh-audit where they lack them.

## Open questions

1. Answered on 2026-12-04 from the official release notes (P) and moved into Design and `00-context.md` section 4.5: the type is `ssh-mldsa44-ed25519`, a composite of ML-DSA-44 and Ed25519, experimental in 10.4 and enabled in 10.6. No pure ML-DSA type exists.
5. ML-DSA-44 is NIST category 2. Is that acceptable for the `cnsa` use case? The IETF draft names `ssh-mldsa87-p384`; no OpenSSH release has it (U).
3. How should the tool handle FIPS-mode hosts, where some hybrid algorithms may be off? Version 1 reports and stops (SSH-R22). The question stays open for a real FIPS host.
4. Should version 1 cover network devices through a read-only audit?
7. Why does the Fedora 45 client not offer `ssh-mldsa44-ed25519`, also with `HostKeyAlgorithms` set? With `-F none` it does (T, 2026-12-06).
8. Answered 2026-12-06 (user), built: the option `pqtk_ssh_accept_pq_user_keys` of the host key role (SSH-R30).
6. Answered 2026-12-06 (user), built: the revert survives a restart of the host, in the SSH, VPN, and front end roles (SSH-R29).

## Facts to verify

See `00-context.md` section 10, item 9.
