# 07 — SSH hardening and key rotation

Prefix: `SSH`. Language: Ansible, Python. Phase: 2. Depends on: spec 11.

## Problem

SSH carries administrative access to almost every server. Recorded SSH sessions contain commands, secrets, and data.
Modern OpenSSH negotiates a hybrid key exchange by default, but old servers, old clients, and hand-edited configs do not.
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

- ssh-audit reports server and client algorithm support.
- `dev-sec/ssh-hardening` Ansible role hardens `sshd_config`. Check its PQ settings; contribute there if the gap is small.
- OpenSSH defaults: `sntrup761x25519-sha512` since 9.0; `mlkem768x25519-sha256` added in 9.9 and default in 10.0.

## Design

### Part 1: Assess

A playbook that collects, per host: OpenSSH version, effective `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,
host key types and sizes, and the key types in every `authorized_keys` file.
It runs `pqtk-probe ssh` from the controller as an outside check. It writes a fleet report.

### Part 2: Key exchange hardening

A role that writes a drop-in file in `/etc/ssh/sshd_config.d/`:

| Profile | `KexAlgorithms` |
|---|---|
| `compat` | Hybrid algorithms first, then the existing classical list. An explicit choice; the default is `pq-required` (`00-context.md` section 6). The report names a classical key exchange as not protected. |
| `pq-required` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and newer hybrids only. |

The role selects algorithms that the installed OpenSSH version supports. It never writes an algorithm the server rejects.

Lockout protection:
1. Validate with `sshd -t`.
2. Start a second `sshd` on a temporary port with the new config. Connect to it.
3. Apply to the main service only after that connection succeeds.
4. Schedule an automatic revert (a systemd timer) that the playbook cancels after a new login succeeds.

### Part 3: Key inventory and rotation

- **Host keys:** generate a new key of the target type, publish it with `UpdateHostKeys` so clients learn it, keep the old key for a window, then remove it.
- **User keys:** report every weak key with its owner and last use, where logs allow. Rotation of user keys needs the user, so the tool produces instructions and tracks progress.
- **Host keys and user keys are signatures.** Under `00-context.md` section 1.6, an attacker who can attack a classical signature can impersonate a host or a user. A larger classical key is not a fix.
- **Target type (changed 2026-12-04):** `ssh-mldsa44-ed25519` where the server and every client have OpenSSH 10.6 or later (`00-context.md` section 4.5). It is a composite of ML-DSA-44 and Ed25519; its protection comes from the ML-DSA part. The role adds this host key and keeps a classical host key for older clients, and the report says that a client that uses the classical key has no protection against a forged host key.
- **Where OpenSSH is older than 10.6:** no PQ signature key type exists. The role reports that as a finding with no fix on that version. RSA 3072 or ECDSA P-384 is a compatibility choice there, not a safe state. The target is a setting.
- The classical types have preference in the default lists of OpenSSH 10.6. The role puts `ssh-mldsa44-ed25519` first in `HostKeyAlgorithms` (server and the generated client config) when the profile is `pq-required`.

The report gives each key a class: `hybrid` for `ssh-mldsa44-ed25519`, `classical` for every other type. Every classical type has the same standing (changed 2026-12-04): the report does not rank Ed25519 below RSA 3072 or P-384. It marks a key that is weak against the attacks of today (for example RSA below 3072 bits) as `weak` also.

### Part 4: Client configuration

A generated `ssh_config` fragment for workstations and CI runners, with the same profiles.

## Requirements

- **SSH-R1** The assess playbook reports the fields listed in Part 1 for each host, as JSON and as a table.
- **SSH-R2** The hardening role writes only a drop-in file and leaves the main `sshd_config` unchanged.
- **SSH-R3** The role writes only algorithms that the installed version supports.
- **SSH-R4** The role tests the new config on a temporary port before it applies the config.
- **SSH-R5** An automatic revert runs if no new login succeeds within a set time (default 5 minutes).
- **SSH-R6** After hardening, `pqtk-probe ssh` shows a hybrid algorithm as the predicted negotiation.
- **SSH-R7** Host key rotation keeps old and new keys valid together for a configurable window.
- **SSH-R8** The inventory lists every user key with type, size, file, owner, and last use when known.
- **SSH-R9** The target key type is one variable, with a documented default and reason. The default is `ssh-mldsa44-ed25519` where the fleet supports it (changed 2026-12-04).
- **SSH-R10** The role supports OpenSSH 8.9 and later. On versions with no hybrid support, it reports and stops.
- **SSH-R11** The role supports Debian, Ubuntu, RHEL-family, and Amazon Linux.
- **SSH-R12** `--check` mode reports all planned changes and makes none.
- **SSH-R13** The docs cover SSH certificates and a CA, and how rotation differs there.
- **SSH-R14** The docs cover Git hosting, CI deploy keys, and bastion hosts as special cases.
- **SSH-R15** The assess report gives each host key and each user key a class: `hybrid` or `classical`, and marks a key that is weak today. No text calls a classical key safe because of its size.
- **SSH-R16** On OpenSSH 10.6 or later, the role can add an `ssh-mldsa44-ed25519` host key and publish it with `UpdateHostKeys`. A test shows with `ssh -vv` that a 10.6 client uses that host key algorithm.
- **SSH-R17** The default profile of the role and of the client fragment is `pq-required`.

## Security requirements

- The tool never reads or transmits a private user key.
- New host private keys are generated on the host and never leave it.
- The revert timer is the main safety control. Test it in every scenario.

## Validation

- Molecule scenarios across OpenSSH 8.9, 9.6, 9.9, and 10.x containers.
- A forced-lockout scenario proves the automatic revert.
- Each scenario asserts the result with `pqtk-probe ssh` and with a real `ssh -vv` client.

## Upstream plan

- Contribute PQ profiles to `dev-sec/ssh-hardening` and PQ checks to ssh-audit where they lack them.

## Open questions

1. Answered on 2026-12-04 from the official release notes (P) and moved into Design and `00-context.md` section 4.5: the type is `ssh-mldsa44-ed25519`, a composite of ML-DSA-44 and Ed25519, experimental in 10.4 and enabled in 10.6. No pure ML-DSA type exists.
2. Which classical host key type stays for old clients: RSA 3072 or ECDSA P-384? It is a compatibility question only. Check client support in old fleets.
5. ML-DSA-44 is NIST category 2. Is that acceptable for the `cnsa` use case? The IETF draft names `ssh-mldsa87-p384`; no OpenSSH release has it (U).
3. How should the tool handle FIPS-mode hosts, where some hybrid algorithms may be off?
4. Should version 1 cover network devices through a read-only audit?

## Facts to verify

See `00-context.md` section 10, item 9.
