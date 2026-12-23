# 03 — Distro remediation

Prefix: `DST`. Language: Ansible, shell, Python. Phase: 2. Depends on: specs 02, 11.

## Problem

Debian 12 and Ubuntu 22.04 and 24.04 ship OpenSSL 3.0. Their nginx and HAProxy packages cannot offer a hybrid group.
These distros run a large share of production hosts. Teams on them cannot wait for the next OS upgrade.

## Users

- A team that runs proxies on virtual machines or bare metal, without containers.
- An enterprise team with change control that needs a reversible, auditable procedure.

## Goals

- Give a host on an old distro a PQ-capable TLS front end with one playbook run.
- Leave the system OpenSSL untouched.
- Make the change reversible.

## Non-goals

- Replacement of the system OpenSSL library. That breaks other packages.
- Support for end-of-life distros.
- A new package repository in version 1, unless option C below is chosen.

## Existing work

- GetPageSpeed has nginx packages for Debian and Ubuntu by subscription; its install step contacts the vendor (P: its repository page, read 2026-12-06). Not tested.
- The nginx.org package for Debian 12 (1.30.8) and the HAProxy community package (`haproxy.debian.net`, 3.2.28) link the OpenSSL 3.0 of the system. Debian 12 has no backport of OpenSSL, nginx, or HAProxy (T, 2026-12-06). So no free repository gives a PQ-capable build there. Ubuntu was not tested for this.

## Design

The role assesses the host and then applies one of three methods. The user can force a method.

| Method | What it does | When to use |
|---|---|---|
| A. Sidecar container | Runs the spec 01 image on the host with Docker or Podman. Moves the public port to it. The old server becomes the backend. | Default. A container runtime exists or can be installed. |
| B. Static binary | Installs an nginx binary that statically links OpenSSL 3.5 under `/opt/pqtk/`. Runs it as a systemd unit beside the system package. | No container runtime allowed. |
| C. Vendor or backport package | Enables a trusted repository that carries a PQ-capable build. | The organization already trusts that repository. |

### What is built (2026-12-06; `plans/distro-remediation.md`)

The user decided: all three methods, the container runtime that the host has, and a firewall rule for the move of the public port.

- **The port move.** The new front end listens on its own port (8443) on the network of the host. An nftables rule in the `prerouting` hook sends the public port from outside to that port. The old server keeps its config and is the backend on `127.0.0.1:80`. A systemd unit, `pqtk-frontend-port`, holds the rule: stop it, and the old server has the public port. Tested: before the rule the probe sees `X25519` on 443, with the rule `X25519MLKEM768`, and after its removal `X25519` again. A connection that starts on the host itself does not pass the rule.
- **Method A.** The image runs with `--network host` as the unit `pqtk-frontend`, with Docker if the host has a working Docker, else with Podman (the role installs Podman from the distribution if neither is there). The image is named by a digest, or comes as an archive with a SHA-256 checksum; the unit names the image by its id. The container reads the key through a group (`--group-add`), because it runs as a user with no rights. Tested with Podman 4.3.1, Podman 3.4.4, and Docker 29.1.3.
- **Method B.** `tools/static-nginx/Dockerfile` builds unmodified nginx 1.30.8 with OpenSSL 3.5.10 linked into the binary, on Ubuntu 22.04 (the oldest C library of the three). Each source is pinned by SHA-256. The role checks the checksum of the archive on the host, unpacks it under `/opt/pqtk/nginx`, and takes the TLS settings from `pqtk-config generate` (DST-R10). The host needs no container runtime.
- **Method C is not available.** No repository was found that the project can test (see "Existing work"). The role stops with that reason. It has no install step that no test covers.
- **The rollback.** A script on the host, `/var/lib/pqtk-frontend/rollback.sh`. The role runs it when a step fails; a timer runs its port part when the check from the controller does not come; the rollback playbook runs it at any later time.
- **DST-R9 is partly open.** The role checks a digest or a checksum. A signature check needs a published release and the release key; both wait for the user.

### Flow

1. **Assess.** Collect distro, OpenSSL version, proxy and version, listening ports, and certificate paths. Run `pqtk-probe` on each TLS port. Write a report.
2. **Plan.** Print the method and every change the role will make. Stop here in `--check` mode.
3. **Apply.** Install the new front end on a temporary port. Run `pqtk-probe check`. Only then move the public port.
4. **Verify.** Run `pqtk-probe check` on the public port. Send a test request.
5. **Roll back** on any failure: restore the saved config and restart the original service.

### Certificates

The new front end reads the existing certificate and key in place. The role sets file permissions through a group, and it does not copy keys.

### Static binary build (method B)

A CI pipeline builds the binary from upstream nginx and OpenSSL source in a pinned build container.
The pipeline publishes the binary with a checksum, a signature, and provenance. The role verifies the signature before install.

## Requirements

- **DST-R1** The role supports Debian 12, Ubuntu 22.04, and Ubuntu 24.04 in version 1.
- **DST-R2** The role never changes or replaces the system OpenSSL package.
- **DST-R3** `--check` mode reports every planned change and makes none.
- **DST-R4** The role tests the new front end on a temporary port before it moves the public port.
- **DST-R5** The role rolls back automatically when verification fails.
- **DST-R6** A separate `rollback` playbook restores the original state at any later time.
- **DST-R7** The role is idempotent. A second run makes no change.
- **DST-R8** The assess step works alone and produces a JSON and a text report per host.
- **DST-R9** The role verifies the signature of each binary or image before use. Built so far: the role accepts an image only by its digest, or an archive only with a SHA-256 checksum that it checks on the host. The signature check is open until a release exists (2026-12-06).
- **DST-R10** The role uses spec 02 to render the TLS fragment.
- **DST-R11** The role preserves client IP addresses to the backend (PROXY protocol or `X-Forwarded-For`), and documents the change.
- **DST-R12** A systemd timer or a documented procedure keeps the front end patched.
- **DST-R13** RHEL 9 and Amazon Linux 2023 support follows in version 2, after their OpenSSL status is verified.
- **DST-R14** A plain shell script offers the assess step for hosts without Ansible.
- **DST-R15** The role does not change the config of the old server. The move of the public port is one firewall rule, and its removal gives the old server the port again.
- **DST-R16** A timer on the host moves the public port back when the check from the controller does not come in a set time (default 120 seconds). The timer survives a restart of the host in its window (changed 2026-12-06; the helper of spec 07, SSH-R29).
- **DST-R17** With method C the role stops with the reason and changes nothing, as long as no repository exists that a test covers.
- **DST-R18** The assess report and the docs say that tools on the host with OpenSSL 3.0 cannot connect to a front end with the profile `pq-required`.
- **DST-R19** The front end can use an old server that has TLS only as its backend: `pqtk_frontend_backend_tls` is `off`, `on` (no check of the certificate), or `verify` (a check against a CA file on the host). A wrong CA file stops the role, and no front end stays. Method B has each value. Method A has `on` for a backend on the loopback address (IMG-R45), and stops with the reason for `verify` and for a backend on another host.

## Security requirements

- Private keys stay in place. The role never transmits or copies them.
- The role adds no third-party repository without an explicit variable set by the user.
- A static binary means the project owns patch speed. State the patch commitment (see IMG-R12) in the README.

## Validation

- The pytest harness (user decision, 2026-12-05; no Molecule) with a systemd container per distribution (`tools/distro-host`) and the stock nginx on port 443, per method: assess, apply, verify, idempotence, rollback. The containers are privileged, and a nested container runtime needs a volume for its storage.
- A forced-failure scenario proves the automatic rollback.
- Each scenario asserts the negotiated group with `pqtk-probe`.

## Upstream plan

- Ask Debian and Ubuntu for backports of OpenSSL 3.5-linked nginx and HAProxy, with usage evidence.
- Contribute to an existing backport if one is active.

## Open questions

1. Is method A acceptable as the default for enterprise users without containers on hosts? Method B exists for them (built 2026-12-06).
2. Does a static nginx build with OpenSSL 3.5 meet enterprise FIPS needs? Probably not. Decide on an AWS-LC FIPS variant.
3. Should the role handle Apache httpd as the existing server in version 1?
4. Answered 2026-12-06 for Debian 12 (T): none with a PQ-capable build. Ubuntu is not checked.
5. Answered 2026-12-06 (user), built for method B: `pqtk_frontend_backend_tls` (DST-R19). Method A cannot do it: the images make the backend hop with the hybrid groups of the profile only (spec 01), and an old server has none (T). The user decided on 2026-12-06: yes, for a loopback address only. Built: IMG-R45 (`PQTK_BACKEND_TLS=local`); method A uses it for `pqtk_frontend_backend_tls=on` with a backend at `127.0.0.1`, `::1`, or `localhost`.
6. Answered 2026-12-06 (user): the port stays open. It has the same profile as the public port, and the docs say so.
7. The static nginx has no HTTP/2 and no stream module in its config. Which modules does version 1 need?

## Facts to verify

See `00-context.md` section 10, items 1, 2, 11.
