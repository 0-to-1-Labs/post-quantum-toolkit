# Plan: spec 07, Parts 3 and 4 — host keys, user keys, and the client config

Date: 2026-12-06. Status: built. The user decided the three questions of section 4 on 2026-12-06.
Method: spec first, test first, and a fact from a real key exchange only.

## 1. What this plan gives

- **Part 3, host keys:** a role adds an `ssh-mldsa44-ed25519` host key and a new RSA 3072 host key, lets clients learn them with `UpdateHostKeys`, and removes the old keys after a window.
- **Part 3, user keys:** the assess report lists each user key with its last use, where the log has it. The tool makes instructions for the user; it does not rotate a user key.
- **Part 4, client config:** the same profiles for the SSH client of a workstation or a CI runner.

## 2. What is known now

All rows are T (tested 2026-12-06, systemd containers, linux/arm64) unless the row says P.

| Fact | Source |
|---|---|
| Fedora 45 has OpenSSH 10.6p1, and Debian forky has 10.6p2. Both know `ssh-mldsa44-ed25519`. No other tested release has it. | `ssh -V`, `ssh -Q key` |
| Ubuntu 26.10 has OpenSSH 10.5p1 with the older name `ssh-mldsa44-ed25519@openssh.com`. A key of that form must be made again (P: the 10.6 release notes). | `ssh -Q key` |
| Fedora rawhide has more types (`ssh-mldsa-44`, `-65`, `-87`). No OpenSSH release note names them. | `ssh -Q key` |
| The default `HostKey` list of OpenSSH 10.6 has `/etc/ssh/ssh_host_mldsa44_ed25519_key`. Debian forky makes that key at install; Fedora 45 does not. | `sshd -T`, `ls` |
| A default 10.6 client uses `ssh-ed25519` against a server that has both keys. With `ssh-mldsa44-ed25519` first in `HostKeyAlgorithms`, it uses the PQ key. | `ssh -vv`, Debian forky client |
| **On Fedora 45 the crypto policy keeps the PQ type out of the server list**, with the key file present. | `ssh -vv`: the server offer |
| **The policy way breaks `sshd` there.** A module with `sign@openssh-server = +MLDSA44-ED25519` writes the name `ssh-mldsa44-ed25519@openssh.com`; `sshd -t` then fails with "Bad key types". | `update-crypto-policies`, `sshd -t` |
| A drop-in file before the policy file, with `HostKeyAlgorithms ssh-mldsa44-ed25519,<the current list>`, works on Fedora 45: a client with the PQ type first gets the PQ key. | `ssh -vv` |
| **The Fedora 45 client does not offer the PQ type** with its system config, also with `-o HostKeyAlgorithms=ssh-mldsa44-ed25519,ssh-ed25519`. With `-F none` it does. The cause is not found. | `ssh -vv`: the client offer |
| `UpdateHostKeys` is on by default in the client. After one login with authentication, a 10.6 client learns each new host key of the server. | `known_hosts` before and after |
| After the server removes the old keys, that client connects with no warning and removes the old entries. | The same |
| A new RSA key needs its own file name and explicit `HostKey` lines. A `HostKey` line replaces the default list, so the drop-in file must name each key. | `sshd -T` |

Not tested yet: a client that did not log in during the window (expected: a host key failure); `UpdateHostKeys` in an OpenSSH 8.9 client; the last use of a user key from the journal.

## 3. Plan facts that failed

1. **The user decision "a crypto policy module" (2026-12-05) does not work for the host key type on Fedora 45.** The policy tool writes a name that OpenSSH 10.6 refuses. Decision 1 below.
2. **Spec 07 says the role adds the PQ host key "where the server and every client have OpenSSH 10.6".** No long-term release has 10.6 today. On most fleets Part 3 can only report.
3. **The removal of the old host keys is the dangerous step,** not the addition. A client that did not log in during the window loses trust in the host. No automatic revert can find that out.

## 4. Decisions for the user

1. **The PQ host key on the Red Hat family.** The policy way gives a config that `sshd` refuses. Proposed: a drop-in file before the policy file, for `HostKeyAlgorithms` only, and only where the policy cannot name the type. `sshd -t` and a real key exchange prove it before the reload.
2. **Hosts with no PQ key type (OpenSSH older than 10.6).** Proposed: the role reports and makes no key there. A new RSA 3072 key alone gives no protection, and each key change is a risk.
3. **How the client config is delivered.** Proposed: an Ansible role for managed hosts, which asks the client binary as the server role does, and a documented fragment for a workstation.

**Answers (2026-12-06):** 1. the drop-in file before the policy; 2. report, and make no key; 3. a role, a fragment, **and a generator command** (`pqtk-config ssh-client`).

## 5. Tasks (after the decisions)

| Task | Covers | Test that proves it |
|---|---|---|
| S3.1 Spec changes: the facts, the decisions, new IDs. `00-context.md` section 4.5. | SSH-R7, SSH-R9, SSH-R16 | Spec review. |
| S3.2 Test hosts: Fedora 45 and Debian forky, pinned by digest. | SSH-R16 | e2e: Ansible reaches them; the version is 10.6. |
| S3.3 The host key role, step "add": the PQ key, the RSA 3072 key, the `HostKey` lines, the PQ type first in `HostKeyAlgorithms`. Lockout protection as in Part 2. | SSH-R7, SSH-R16, SSH-R21 | e2e: a 10.6 client with the PQ type first uses the PQ key (`ssh -vv`); a default client still connects; a client learns the new keys. |
| S3.4 The host key role, step "remove": an explicit second run, refused before the window ends. | SSH-R7 | e2e: a client that logged in during the window connects after the removal; a client that did not gets a host key failure, and the docs say it. |
| S3.5 User keys: the last use from the log, the instructions, the progress file. | SSH-R8 | e2e: a login with one key; the report gives that key a last use and another key none. |
| S3.6 The client config role and the fragment. | SSH-R9, SSH-R17 | e2e: a hardened client negotiates a hybrid key exchange and refuses a classical-only server under `pq-required`. |
| S3.7 Docs: the three special cases (SSH certificates and a CA; Git hosting and deploy keys; bastion hosts), the limits. `crypto-change-review`. | SSH-R13, SSH-R14 | The unit tests of the docs; the review list. |

**Gate after S3.4 and after S3.7: report to the user.**

## 5.1 Progress

| Task | State |
|---|---|
| S3.1 | Done. New IDs: SSH-R23 to SSH-R28. UG-21 is new. Open questions 7 and 8 are new. |
| S3.2 | Done. Fedora 45 needs Python 3.13 for the Ansible 2.19 of the test controller. |
| S3.3, S3.4 | Done. `ansible/ssh-hostkeys.yml`; 6 tests in `tests/e2e/test_ssh_hostkeys.py`. The lockout protection is now the shared role `pqtk_ssh_guard`. |
| S3.5 | Done. The last use comes from the journal. `pqtk-ssh-user-keys.txt` has the keys, the numbers, and the steps. |
| S3.6 | Done. `ansible/ssh-client.yml` and `pqtk-config ssh-client`; 5 tests in `tests/e2e/test_ssh_client.py`. |
| S3.7 | Done for the guide and the limits. The review list: by hand. |

Facts found in the build (T, 2026-12-06):
- OpenSSH 10.6 prints the option names of `sshd -T` with capital letters. The first facts script missed them; the lockout protection caught the bad plan and restored the host.
- A controller that checks host keys has no entry for the test port. The guard now uses `HostKeyAlias`.
- A PQ user key logs in to Debian forky. Fedora 45 refuses it.
- The Fedora 45 client does not use the PQ host key, also with the fragment.

## 6. Risks

- **A host key change can break trust for each client of a host.** The add step is safe for a client with `UpdateHostKeys`; the remove step is not safe for a client that was away.
- **The test hosts with 10.6 are a release of six months (Fedora) and a rolling branch (Debian forky).** The pins hold the test; the facts can change with the next package.
