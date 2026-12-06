# Plan: spec 07 — SSH hardening, Parts 1 and 2 first

Date: 2026-12-05. Status: in work. The user decided the four questions of section 4 on 2026-12-05.
Order: third in `specs/README.md`, "Order of the remaining work".
Method: spec first, test first, and a fact from a real key exchange only.

## 1. What this plan gives

- **Part 1, assess:** a playbook that reports the SSH state of each host and changes nothing.
- **Part 2, harden:** a role that writes one drop-in file for the key exchange, with protection against a lockout.

Parts 3 (host keys and user keys) and 4 (the client fragment) get their own plan after the gate of Part 2.
Reason: Part 2 holds the main risk, the lockout. Its design must be proven before more work stands on it.

## 2. What is known now

All rows are T (tested 2026-12-05 in a container of the named image, linux/arm64) unless the row says P.

| Fact | Source |
|---|---|
| Ubuntu 22.04 has OpenSSH 8.9p1. Its one hybrid algorithm is `sntrup761x25519-sha512@openssh.com`. The default server list has it after five classical algorithms. | `ssh -Q kex`, `sshd -T` |
| Ubuntu 24.04 has 9.6p1, with the same one hybrid algorithm, first in the list. Debian 12 has 9.2p1 and both `sntrup761` names. | The same |
| Debian 13 has 10.0p2, and Alpine 3.23 has 10.2p1. `mlkem768x25519-sha256` is first. | The same |
| Rocky Linux 9 and Amazon Linux 2023 have 9.9p1. The binary knows the three hybrid algorithms, but **the system crypto policy (`DEFAULT`) removes each one**, on the server and on the client. | `sshd -T`, `ssh -G` |
| On those two, a drop-in file takes effect only when its name sorts before `50-redhat.conf`. `10-pqtk.conf` works; `90-pqtk.conf` has no effect. | `sshd -T` |
| On those two, **a default client cannot connect to a `pq-required` server**: "no matching key exchange method found". The same client connects with `-o KexAlgorithms=mlkem768x25519-sha256`. | `ssh -vv`, a real key exchange |
| AlmaLinux 10 has 9.9p1 with `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, and `mlkem1024nistp384-sha384` first, by its crypto policy. Its drop-in directory has `40-redhat-crypto-policies.conf`. | `sshd -T` |
| **Amazon Linux 2 has OpenSSH 7.4p1: no hybrid algorithm and no drop-in directory.** | `ssh -Q kex` |
| No tested distribution release has the key type `ssh-mldsa44-ed25519`. Only Alpine edge (OpenSSH 10.6) has it. | `ssh -Q key`; `tools/openssh-pq` |
| systemd runs as the first process of a privileged Debian 13 container on this machine, and `ssh.service` is active. It does not start in a container with no privilege. | `systemctl` |
| A systemd timer has an accuracy of one minute by default. A 3-second timer fired only with `AccuracySec=1s`. | `systemd-run` |
| `sntrup761x25519-sha512@openssh.com` is from OpenSSH 8.5, off by default; 9.0 made it the default. `Include` in `sshd_config` is from 8.2. | P, the release notes of 8.2, 8.5, 9.0 |
| The `dev-sec` role `ssh_hardening` writes the main `sshd_config`, not a drop-in. Its newest list (8.5) is `sntrup761x25519-sha512@openssh.com`, then two classical algorithms. It has no `mlkem768x25519-sha256` and no `ssh-mldsa44-ed25519`. Apache-2.0. | P, the role files on `master`, read 2026-12-05 |
| ssh-audit 3.9.0 (2026-07-04) warns about each key exchange with no PQ part. Its development version knows `ssh-mldsa44-ed25519`. | P, the change log |

## 3. Plan facts that failed

1. **SSH-R11 names Amazon Linux, and SSH-R10 sets the floor at OpenSSH 8.9.** Amazon Linux 2 has 7.4. The two requirements agree only if "Amazon Linux" means 2023, or if the role reports and stops on Amazon Linux 2.
2. **Spec 07 says that modern OpenSSH negotiates a hybrid by default.** That is false on Rocky Linux 9 and Amazon Linux 2023: the crypto policy removes the hybrid algorithms from OpenSSH 9.9.
3. **Lockout by the client.** The lockout protection of the spec tests the connection of the controller only. Another client with no hybrid algorithm (the default of Rocky Linux 9, Amazon Linux 2023, and OpenSSH 7.4) fails after the change. The default client of OpenSSH 8.9 has one hybrid algorithm. The assess report must say it before the role runs, and the docs must say it.
4. **The revert timer** needs `AccuracySec`; with the default, a 5-minute revert can run up to one minute late. It is a design detail, not a blocker.

## 4. Decisions for the user

1. **Amazon Linux 2 and each host below the floor.** Proposed: the role reports "no hybrid key exchange on this version" and stops for that host. SSH-R11 changes to "Amazon Linux 2023".
2. **The test tool.** CLAUDE.md says Molecule. Each other test of the project runs in the pytest harness, which has the probe and the `ssh -vv` checks. Proposed: the pytest harness runs `ansible-playbook` against systemd containers; no Molecule.
3. **The Red Hat crypto policy.** Proposed: the drop-in file has the name `10-pqtk-kex.conf`, so it comes before `50-redhat.conf`. The role does not change the system crypto policy. On a host in FIPS mode the role reports and stops.
4. **The classical host key that stays (open question 2).** Proposed: the role keeps the keys that the host has, and makes no new classical key.

**Answers (2026-12-05):** 1. report and stop; 2. the pytest harness; 3. **a crypto policy module**, not the drop-in; 4. **a new RSA 3072 key**.

Facts for answer 3 (T, 2026-12-05): a module with the scope `openssh-server` changes the server list only, on Rocky Linux 9 and Amazon Linux 2023; the client list and the OpenSSL groups stay. `key_exchange = KEM-ECDH SNTRUP` with `group = MLKEM768-X25519 X25519` gives `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com`. AlmaLinux 10 refuses `SNTRUP`: the module text differs by major version.

## 5. Tasks

| Task | Covers | Test that proves it |
|---|---|---|
| S1.1 Spec changes: the facts of section 2 into `00-context.md` section 4.5; the decisions into spec 07; new IDs. | SSH-R10, SSH-R11 | Spec review. |
| S1.2 The test hosts: systemd containers of Ubuntu 22.04 and 24.04, Debian 13, Rocky Linux 9, Amazon Linux 2023, pinned by digest. A harness helper runs a playbook against them. | SSH-R11 | e2e: Ansible reaches each host over SSH. |
| S1.3 The assess playbook: the fields of spec 07 Part 1, the class of each key, and the outside check with `pqtk-probe ssh`. JSON and a table. | SSH-R1, SSH-R15 | e2e: the report of each host equals `sshd -T` and the probe result. No file on the host changes. |
| S1.4 The data: which hybrid algorithm each OpenSSH version supports, in `profiles.toml` or beside it, with a source for each row. | SSH-R3 | Unit; e2e: `sshd -t` accepts the list on each test host. |
| S1.5 The role, with no lockout protection yet: the drop-in file under `pq-required` and `compat`; `--check`. | SSH-R2, SSH-R3, SSH-R6, SSH-R12, SSH-R17 | e2e per host: `pqtk-probe ssh` and a real `ssh -vv` show a hybrid; a classical-only client fails under `pq-required`; `--check` changes no file. |
| S1.6 Lockout protection: `sshd -t`, the second `sshd` on a temporary port, the revert timer, the cancel after a new login. | SSH-R4, SSH-R5 | e2e: a forced lockout (the controller's client is made classical-only) and the old config is back after the time. A good run leaves no timer. |
| S1.7 A host below the floor, and a host in FIPS mode: report and stop. | SSH-R10 | e2e with Amazon Linux 2. FIPS mode: not possible in a container; a unit test of the detection. |
| S1.8 Docs, the upstream gaps (the `dev-sec` role, the crypto policy), `crypto-change-review`. | SSH-R13, SSH-R14 (partly) | The unit tests of the docs; the review list. |

**Gate after S1.3 and after S1.8: report to the user.**

## 5.1 Progress

| Task | State |
|---|---|
| S1.1 | Done. Changed: SSH-R2, SSH-R10, SSH-R11. New: SSH-R18 to SSH-R22. |
| S1.2 | Done. `tools/ssh-host` (six hosts) and `tools/ansible-controller`. Amazon Linux 2 runs `sshd` with no systemd: systemd 219 does not start on a cgroup v2 Docker host. |
| S1.3 | Done. `ansible/ssh-assess.yml`; 40 tests in `tests/e2e/test_ssh_assess.py`. The facts come from a shell script, so the report covers Amazon Linux 2 also. |
| S1.4 | Done, with another design: no version table. The role asks the binary (`ssh -Q kex`) and takes the hybrid algorithms of `profiles.toml` that it knows. |
| S1.5 | Done. `ansible/ssh-harden.yml`, role `pqtk_ssh_kex`. AlmaLinux 10 is a seventh test host: its policy language differs. |
| S1.6 | Done. The order changed: the timer comes first. Tests: a controller that cannot use the new list (no change stays), and the timer on each of the six hosts. |
| S1.7 | Done for the floor (Amazon Linux 2, e2e). FIPS mode: a unit test of the detection only. |
| S1.8 | Done. UG-19 and UG-20 are new. |

Facts found in the build (T, 2026-12-05):
- `update-crypto-policies --set` restarts `sshd` at once. The role uses `--no-reload`.
- The policy builder of the vendor fails on AlmaLinux 10, so no candidate list is possible before the change. The role applies with `--no-reload` and checks `sshd -T`.
- A release 10 server under `pq-required` offers `mlkem768x25519-sha256` only. A client with `sntrup761` only cannot connect.
- The Red Hat family has mode 000 on `/etc/shadow`; the AppArmor profile `unix-chkpwd` of an Ubuntu Docker host then refuses each login in a container. It is a fact of the test rig, not of the role.

## 6. Risks

- **The revert is the main safety control.** A test must prove it on each test host, not on one.
- **A container is not a real host.** PAM, SELinux, socket activation (`ssh.socket` on Ubuntu 24.04), and a cloud agent can change the result. The docs must say what the tests cover.
- **Privileged containers in CI.** The systemd hosts need them. If the CI runner refuses, these tests run locally only, and the report says so.
