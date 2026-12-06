# Plan: spec 03 — distro remediation

Date: 2026-12-06. Status: built. The user decided the three questions of section 4 on 2026-12-06.
Order: sixth in `specs/README.md`, "Order of the remaining work". Spec 04 follows.
Method: spec first, test first, and a fact from a real handshake only.

## 1. What this plan gives

A host with Debian 12, Ubuntu 22.04, or Ubuntu 24.04 gets a TLS front end that negotiates a hybrid group, with one playbook run and a way back.
The system OpenSSL and the old server stay as they are.

## 2. What is known now

All rows are T (tested 2026-12-06 in a systemd container of each distribution, linux/arm64).

| Fact | Detail |
|---|---|
| The three distributions have OpenSSL 3.0: 3.0.22 (Debian 12), 3.0.2 (Ubuntu 22.04), 3.0.13 (Ubuntu 24.04). | `apt-cache policy` |
| Their nginx packages are 1.22.1, 1.18.0, and 1.24.0, built with that OpenSSL. HAProxy: 2.6.12, 2.4.30, 2.8.30. Apache: 2.4.71, 2.4.52, 2.4.58. | The same; `nginx -V` |
| Each one has Podman as a package: 4.3.1, 3.4.4, 4.9.3. Each one has `docker.io` also. | The same |
| **Method A works with the Podman of each distribution.** `pqtk-nginx` with `-p 443:8443` in front of the stock nginx: `pqtk-probe tls localhost:443` gives `X25519MLKEM768`. | `podman run`, the probe |
| The image reads the key of the host through a group: the key has mode 0640 and a group, and the container gets that group with `--group-add`. No copy of the key. | The same |
| The image cannot listen on a port below 1024 itself (`PQTK_LISTEN` must be above 1024). The public port comes from the port mapping of Podman. | `docs/proxy-images.md`; the test |
| The `curl` of each host (OpenSSL 3.0) cannot connect to the new front end under `pq-required`. | `curl` on the host |
| Podman needs `dbus` on the host. A minimal host has none. | The error "cannot open sd-bus" |
| In the test rig, Podman needs a volume for `/var/lib/containers`: the overlay driver does not work on the overlay file system of the outer container. A real host has a disk. | The error of `podman run` |
| Podman 3.4 (Ubuntu 22.04) gives a loaded image another name (`localhost/dev:latest`) than Podman 4 does. | `podman load` |

Not verified yet: a request from the front end to the old server as the backend; the client address that the old server sees; a vendor or backport repository with a PQ-capable build (method C); a static nginx build (method B).

## 3. What the facts change in spec 03

1. **Method A needs no change of the old server's config for the test port.** The open point is the move of the public port: the old server holds port 443. Decision 3 below.
2. **DST-R9 (verify the signature of each image) cannot be complete today.** The project has no published image and no release key yet; both wait for the user. The role can require an image reference with a digest now, and verify a signature when a key is given.
3. **The Validation section names Molecule.** The user decided on 2026-12-05 that the pytest harness tests the roles.
4. **The assess step must warn about the host's own clients.** Tools on the host with OpenSSL 3.0 (`curl`, monitoring checks) cannot reach the new front end under `pq-required`.

## 4. Decisions for the user

1. **The methods of the first build.** Proposed: the assess step, method A, and the rollback. Method B (a static binary) needs a signed release pipeline, which waits for the release key. Method C needs a repository that I must find and verify first.
2. **The container runtime of method A.** Proposed: Podman from the distribution. It needs no daemon, each of the three distributions has it, and systemd runs the container as a unit.
3. **How the public port moves.** The old server holds port 443. Proposed: a firewall rule (nftables) sends port 443 from outside to the new front end; the old server keeps its config and becomes the backend on its own port. The rollback removes one rule. The other way is a change of the old server's config, which differs for nginx, HAProxy, and Apache.

**Answers (2026-12-06):** 1. **all three methods**; 2. **the runtime that the host has**; 3. a firewall rule.

## 5. Tasks (after the decisions)

| Task | Covers | Test that proves it |
|---|---|---|
| D1 Spec changes: the facts, the decisions, new IDs. `00-context.md`. | All | Spec review. |
| D2 Test hosts: the three distributions with systemd, a stock nginx with TLS on 443, and a volume for Podman. | DST-R1 | e2e: the stock server answers; the probe sees a classical group. |
| D3 Assess: the distribution, OpenSSL, the server and its version, the TLS ports, the certificate paths, the probe result per port. JSON and text. A shell script for a host with no Ansible. | DST-R8, DST-R14 | e2e: the report equals the host. |
| D4 Plan and check mode. | DST-R3 | e2e: `--check` prints each change and makes none. |
| D5 Apply, method A: the image by digest, the unit, the test port, `pqtk-probe check`, then the public port. The config fragment comes from spec 02. | DST-R2, DST-R4, DST-R9 (digest), DST-R10, DST-R11 | e2e per distribution: the probe sees a hybrid group on the public port; a request reaches the old server; the old server sees the client address; the OpenSSL package is as before. |
| D6 The automatic rollback, and the rollback playbook. | DST-R5, DST-R6 | e2e: a forced failure restores the old state; the playbook does the same later. |
| D7 Idempotence, and the way to keep the front end patched. | DST-R7, DST-R12 | e2e: a second run changes nothing. |
| D8 Docs, `crypto-change-review`. | Security requirements | The unit tests of the docs; the review list. |

**Gate after D3 and after D8: report to the user.**

## 5.1 Progress

| Task | State |
|---|---|
| D1 | Done. New IDs: DST-R15 to DST-R18. DST-R9 is partly open. |
| D2 | Done. `tools/distro-host`, `tests/e2e/distro_hosts.py`. |
| D3 | Done. `ansible/frontend-assess.yml`; the script runs alone with `--text`. |
| D4 to D7, method A | Done. `ansible/frontend-apply.yml`, `ansible/frontend-rollback.yml`; `tests/e2e/test_frontend_method_a.py`. |
| Method B | Done. `tools/static-nginx`; `tests/e2e/test_frontend_method_b.py`. |
| Method C | No repository found that a test can cover. The role stops with the reason. |
| D8 | Done for the guide. The review list: by hand. |

Facts found in the build (T, 2026-12-06):
- The same image archive has another image id in Docker than in Podman. The pin is the SHA-256 of the archive.
- Podman 3.4 prints another line for a loaded image than Podman 4.
- Docker 29 keeps images under `/var/lib/containerd`; the test rig needs a volume there also.
- The nginx.org package and the HAProxy community package for Debian 12 link the system OpenSSL 3.0.

## 6. Risks

- **The move of the public port can cut the service.** The test on the temporary port and the automatic rollback are the controls. The rollback must work with no controller, as in spec 07.
- **Nested containers in the test rig are not a real host.** The network of Podman inside a container can differ from a host with a real interface.
- **The project owns the patch speed of the front end** (the image). DST-R12 needs an answer that works with no project release yet.
