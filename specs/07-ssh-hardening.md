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
| `compat` | Hybrid algorithms first, then the existing classical list. |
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
- **Target types, today:** RSA 3072 or larger, or ECDSA P-384, as the interim choice. This follows the NSA root guidance.
- **Target types, later:** the OpenSSH ML-DSA composite key type, once it is stable and on by default. The target is a setting.

The tool treats Ed25519 as "review", not "broken". The evidence is an inference, and Ed25519 is the common default. State this in the report.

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
- **SSH-R9** The target key type is one variable, with a documented default and reason.
- **SSH-R10** The role supports OpenSSH 8.9 and later. On versions with no hybrid support, it reports and stops.
- **SSH-R11** The role supports Debian, Ubuntu, RHEL-family, and Amazon Linux.
- **SSH-R12** `--check` mode reports all planned changes and makes none.
- **SSH-R13** The docs cover SSH certificates and a CA, and how rotation differs there.
- **SSH-R14** The docs cover Git hosting, CI deploy keys, and bastion hosts as special cases.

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

1. What is the exact name and status of the OpenSSH ML-DSA key type? Sources conflict.
2. Should the default interim host key be RSA 3072 or ECDSA P-384? Check client support in old fleets.
3. How should the tool handle FIPS-mode hosts, where some hybrid algorithms may be off?
4. Should version 1 cover network devices through a read-only audit?

## Facts to verify

See `00-context.md` section 10, item 9.
