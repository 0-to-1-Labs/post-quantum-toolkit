# Distro remediation

Debian 12, Ubuntu 22.04, and Ubuntu 24.04 ship OpenSSL 3.0. Their nginx and HAProxy packages cannot offer a hybrid group.
This Ansible role gives such a host a PQ-capable TLS front end with one playbook run.

It leaves the system OpenSSL untouched, and it is reversible.

## Which distro has what

| Distro | OpenSSL | Hybrid groups with the system packages |
|---|---|---|
| Debian 13 | 3.5.9 | Yes. You do not need this role; use [the config generator](config-generator.md). |
| Debian 12 | 3.0 | No |
| Ubuntu 22.04, 24.04 | 3.0 | No |

<!-- TODO: add RHEL 9, RHEL 10, Ubuntu 26.04, Alpine, and Amazon Linux 2023 when their OpenSSL versions are verified (specs/00-context.md section 10, item 11). -->

## Three methods

The role assesses the host and then applies one method. You can force a method.

| Method | What it does | Use it when |
|---|---|---|
| **A. Sidecar container** | Runs a [proxy image](proxy-images.md) on the host with Docker or Podman. Moves the public port to it. The old server becomes the backend. | The default. A container runtime exists or can be installed. |
| **B. Static binary** | Installs an nginx binary that statically links OpenSSL 3.5, below `/opt/pqtk/`. Runs it as a systemd unit beside the system package. | No container runtime is permitted. |
| **C. Vendor or backport package** | Enables a trusted repository that has a PQ-capable build. | Your organization already trusts that repository. |

The role adds no third-party repository unless you set a variable for it.

## The flow

```mermaid
flowchart TD
    a["1. Assess<br/>distro, OpenSSL, proxy, ports, certificate paths.<br/>Run pqtk-probe on each TLS port."] --> b["2. Plan<br/>print the method and every change"]
    b -- "--check mode stops here" --> stop(["No change"])
    b --> c["3. Apply<br/>install the new front end on a temporary port"]
    c --> d{"pqtk-probe check<br/>on the temporary port"}
    d -- Pass --> e["Move the public port"]
    d -- Fail --> r["5. Roll back<br/>restore the saved config,<br/>restart the original service"]
    e --> f{"4. Verify<br/>pqtk-probe check on the public port,<br/>and a test request"}
    f -- Pass --> done(["Done"])
    f -- Fail --> r
```

The role tests the new front end on a temporary port **before** it moves the public port.
A failure at any step starts the rollback. A separate `rollback` playbook restores the original state at any later time.

The role is idempotent: a second run makes no change.

## Assess only

The assess step works alone. It writes a JSON report and a text report per host, and it changes nothing.
For a host with no Ansible, a plain shell script gives the same assessment.

<!-- TODO: add the playbook names, the variables, and one full example command when they are final. -->

## Certificates

The new front end reads the certificate and key that you already have, in place.
The role gives access through a group permission. It never copies or sends a private key.

## Client addresses

A new front end in front of the old server changes the source address that the old server sees.
The role keeps the client address for the backend, through the PROXY protocol or `X-Forwarded-For`. Check the access rules and the logs of the old server after the change.

## Signatures

The role verifies the signature of each image or binary before it uses it.
The static binary of method B comes from upstream nginx and OpenSSL source, built in a pinned container, with a checksum, a signature, and provenance.

## Limits

- The role covers Debian 12, Ubuntu 22.04, and Ubuntu 24.04.
- The role never changes or replaces the system OpenSSL package. Other software on the host keeps OpenSSL 3.0.
- The new front end protects the client-to-proxy hop. The hop to the old server is on the same host.
- With method B, the project owns the patch speed of that binary. Keep it patched: the role installs a systemd timer or documents the procedure.
- The static binary makes no FIPS claim.
