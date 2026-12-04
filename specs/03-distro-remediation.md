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

- GetPageSpeed sells nginx packages that bundle OpenSSL 3.5.
- HAProxy vendor packages include hybrid groups.
- Backport repositories may carry newer builds. Verify per distro.

## Design

The role assesses the host and then applies one of three methods. The user can force a method.

| Method | What it does | When to use |
|---|---|---|
| A. Sidecar container | Runs the spec 01 image on the host with Docker or Podman. Moves the public port to it. The old server becomes the backend. | Default. A container runtime exists or can be installed. |
| B. Static binary | Installs an nginx binary that statically links OpenSSL 3.5 under `/opt/pqtk/`. Runs it as a systemd unit beside the system package. | No container runtime allowed. |
| C. Vendor or backport package | Enables a trusted repository that carries a PQ-capable build. | The organization already trusts that repository. |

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
- **DST-R9** The role verifies the signature of each binary or image before use.
- **DST-R10** The role uses spec 02 to render the TLS fragment.
- **DST-R11** The role preserves client IP addresses to the backend (PROXY protocol or `X-Forwarded-For`), and documents the change.
- **DST-R12** A systemd timer or a documented procedure keeps the front end patched.
- **DST-R13** RHEL 9 and Amazon Linux 2023 support follows in version 2, after their OpenSSL status is verified.
- **DST-R14** A plain shell script offers the assess step for hosts without Ansible.

## Security requirements

- Private keys stay in place. The role never transmits or copies them.
- The role adds no third-party repository without an explicit variable set by the user.
- A static binary means the project owns patch speed. State the patch commitment (see IMG-R12) in the README.

## Validation

- Molecule scenarios per distro and per method, each with: assess, apply, verify, idempotence, rollback.
- A forced-failure scenario proves the automatic rollback.
- Each scenario asserts the negotiated group with `pqtk-probe`.

## Upstream plan

- Ask Debian and Ubuntu for backports of OpenSSL 3.5-linked nginx and HAProxy, with usage evidence.
- Contribute to an existing backport if one is active.

## Open questions

1. Is method A acceptable as the default for enterprise users without containers on hosts?
2. Does a static nginx build with OpenSSL 3.5 meet enterprise FIPS needs? Probably not. Decide on an AWS-LC FIPS variant.
3. Should the role handle Apache httpd as the existing server in version 1?
4. Which backport repositories exist today for each distro?

## Facts to verify

See `00-context.md` section 10, items 1, 2, 11.
