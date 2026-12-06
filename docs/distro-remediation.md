# Distro remediation

Debian 12, Ubuntu 22.04, and Ubuntu 24.04 have OpenSSL 3.0. Their nginx, HAProxy, and Apache packages cannot offer a hybrid group.
These playbooks give such a host a TLS front end with post-quantum key exchange in one run. The system OpenSSL and the old server stay as they are.

## Which distro has what

Tested on 2026-12-06 in a container of each release:

| Distribution | OpenSSL | nginx | HAProxy | Apache | The stock nginx negotiates |
|---|---|---|---|---|---|
| Debian 12 | 3.0.22 | 1.22.1 | 2.6.12 | 2.4.71 | `X25519` (classical) |
| Ubuntu 22.04 | 3.0.2 | 1.18.0 | 2.4.30 | 2.4.52 | `X25519` (classical) |
| Ubuntu 24.04 | 3.0.13 | 1.24.0 | 2.8.30 | 2.4.58 | `X25519` (classical) |

Debian 13 has OpenSSL 3.5 and needs no front end. The role changes nothing on a distribution that is not in this table, and says why.

## How it works

The new front end listens on its own port (8443). It ends TLS with a hybrid group and sends each request to the old server as plain HTTP on the host itself.
One firewall rule then sends the public port (443) from outside to the front end. The old server keeps its config and its port.

```mermaid
flowchart LR
    c["Client"] -->|"TLS, port 443"| r["nftables rule<br/>443 to 8443"]
    r --> f["PQTK front end<br/>port 8443, hybrid group"]
    f -->|"HTTP, 127.0.0.1:80"| o["Old server<br/>config not changed"]
```

To go back, the role removes the rule. The old server answers on port 443 again at once.

## Three methods

| Method | What it is | When to use it | State |
|---|---|---|---|
| A | A PQTK proxy image in a container, on the network of the host. | The host has Docker or Podman, or can get one from the distribution. The default. | Built and tested on the three distributions, with Podman 3.4 and 4.3 and with Docker 29. |
| B | A static nginx with OpenSSL 3.5 inside the binary, under `/opt/pqtk/nginx`, as a systemd unit. | No container runtime is permitted. | Built and tested on the three distributions. |
| C | A package from a repository that you trust. | You have such a repository. | Not available: see below. |

**Method C.** The project found no package repository with a PQ-capable build that it can test. Tested on Debian 12: Debian has no backport of OpenSSL, nginx, or HAProxy; the nginx.org package (1.30.8) and the HAProxy community package (3.2.28) both use the OpenSSL 3.0 of the system.
One commercial repository has nginx packages; it needs a subscription, and its install step contacts the vendor. The role has no install step for a repository that the project cannot test: with `pqtk_frontend_method=c` it stops and says so.

## The steps

### 1. Assess

```
ansible-playbook -i inventory ansible/frontend-assess.yml
```

The playbook changes nothing. It writes `pqtk-frontend-report.json` and `pqtk-frontend-report.txt`: the distribution, the OpenSSL version, the server, its TLS ports, the certificate and key paths, and the group that `pqtk-probe` negotiates with each TLS port from the controller.

On a host with no Ansible, copy one script and run it:

```
sudo sh pqtk-frontend-facts.sh --text
```

The script is `ansible/roles/pqtk_frontend_facts/files/pqtk-frontend-facts.sh`. It reads only, and it prints the path of a key, never its content.

### 2. Plan

```
ansible-playbook -i inventory ansible/frontend-apply.yml --check -e ...
```

`--check` prints each change and makes none.

### 3. Apply

Method A, with an image by its digest, or with an archive and its checksum:

```
ansible-playbook -i inventory ansible/frontend-apply.yml \
  -e pqtk_frontend_image=registry.example/pqtk-nginx@sha256:<64 hex>

ansible-playbook -i inventory ansible/frontend-apply.yml \
  -e pqtk_frontend_image_archive=pqtk-nginx.tar \
  -e pqtk_frontend_image_archive_sha256=<64 hex>
```

Method B, with the archive of `tools/static-nginx` and its checksum:

```
docker build -f tools/static-nginx/Dockerfile -o type=local,dest=out tools/static-nginx

ansible-playbook -i inventory ansible/frontend-apply.yml -e pqtk_frontend_method=b \
  -e pqtk_frontend_binary_archive=out/pqtk-nginx-static-1.30.8-openssl-3.5.10-x86_64.tar.gz \
  -e pqtk_frontend_binary_sha256=<64 hex>
```

The role does these steps, and stops at the first one that fails:

1. It sets the front end up on port 8443. The public port is not touched yet.
2. It checks the front end against the profile with `pqtk-probe check`, and it checks that the old server answers as the backend.
3. It starts a timer on the host, then adds the firewall rule.
4. It checks the public port with `pqtk-probe check` from the controller, and cancels the timer.

If a step fails, the role takes the front end away and the old server has its port. If the check of step 4 does not come in time (`pqtk_frontend_confirm_seconds`, default 120), the timer moves the public port back, also when the controller cannot reach the host any more.

A second run with the same settings changes nothing.

### 4. Roll back, at any later time

```
ansible-playbook -i inventory ansible/frontend-rollback.yml
```

Or on the host: `sudo sh /var/lib/pqtk-frontend/rollback.sh`. It removes the rule, the units, and, for method B, the static nginx and its config. For method A it gives the key file its owner, group, and mode from before.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `pqtk_frontend_method` | `a` | `a`, `b`, or `c`. |
| `pqtk_profile` | `pq-required` | The profile. `compat` permits clients with no hybrid group. |
| `pqtk_frontend_public_port` | `443` | The port that clients use. |
| `pqtk_frontend_port` | `8443` | The port of the front end. It must be above 1024. |
| `pqtk_frontend_backend` | `127.0.0.1:80` | The old server: `host:port`. |
| `pqtk_frontend_backend_tls` | `off` | Method B only. `off`: plain HTTP. `on`: TLS with no check of the certificate, for an old server that has TLS only. `verify`: TLS with a check against `pqtk_frontend_backend_ca`. |
| `pqtk_frontend_backend_ca` | none | A PEM file on the host, for `verify`. The host part of `pqtk_frontend_backend` must then be a name of the backend certificate. |
| `pqtk_frontend_cert`, `pqtk_frontend_key` | The one pair of the old server's config | Set both when the host has more than one pair. |
| `pqtk_frontend_runtime` | Docker if the host has a working Docker, else Podman | Method A. The role installs Podman from the distribution if the host has neither. |

## Certificates

The front end reads the certificate and the key of the host in place. The role makes no copy of the key; a test searches the host for one.

- **Method A:** the container runs as a user with no rights. The role gives the key file the group `pqtk-cert` and read permission for that group, and the container gets that group. The rollback restores the owner, the group, and the mode.
- **Method B:** the master process of the static nginx runs as root, as the system nginx does. The key file does not change.

## Client addresses

The old server now sees each request from `127.0.0.1`. The front end puts the address of the client into the header `X-Forwarded-For`.
To log or use the client address, set the old server to read that header from `127.0.0.1` only. For nginx: `set_real_ip_from 127.0.0.1;` and `real_ip_header X-Forwarded-For;`. The role does not change the config of the old server.

## What you must know before you apply

- **Tools on the host cannot reach the front end under `pq-required`.** The `curl` of these distributions has OpenSSL 3.0. A health check or a monitoring agent with that library fails against the new port. Tested: the same `curl` connects under `compat`. Check your monitoring before the move, or use `compat` first.
- **The rule counts for a connection from outside.** A connection that starts on the host itself still goes to the old server on port 443.
- **Port 8443 is open on the host also.** A client can use it directly. It has the same profile.
- **An old server that has TLS only can be the backend with method B.** Set `pqtk_frontend_backend=127.0.0.1:443` and `pqtk_frontend_backend_tls=on`. That hop is on the host itself and has classical TLS; it never leaves the host. With `on`, the front end does not check the certificate of the old server.
- **Method A needs a plain HTTP backend.** The image connects to its backend with a hybrid group only, and the old server has none. With a TLS backend setting, method A stops and says so.

## Signatures and patches

- **What the role checks today:** an image only by its digest, and an archive only with its SHA-256 checksum. It refuses an image name with no digest.
- **What is open:** a signature check of the image or of the static binary. The project has no published release and no release key yet. Until then, you build the image and the binary yourself from this repository, and the checksum is your own.
- **Patches are yours to apply.** The front end does not get updates from the distribution. For a new image or a new binary, run the apply playbook again with the new digest or checksum. Method B means that a fix in nginx or OpenSSL needs a new build.
- The static nginx is unmodified upstream source: nginx 1.30.8 and OpenSSL 3.5.10, each pinned by SHA-256. The nginx archive had a good PGP signature of its release signer on 2026-12-06.

## Limits

- Debian 12, Ubuntu 22.04, and Ubuntu 24.04 only. RHEL 9 and Amazon Linux 2023 are not covered.
- The role does not replace or change the system OpenSSL. Other programs on the host still use OpenSSL 3.0.
- The timer is on the disk of the host with a fixed time. It survives a restart: after a restart in the window, the old server gets the public port back at that time, or at once when the time passed while the host was down.
- The tests use containers with systemd. A real host has a real network interface and can have its own firewall rules; try one host first.
- The front end protects the key exchange. The certificate stays classical: see [Private PKI](private-pki.md).
- No FIPS claim. The static nginx is not a validated module.
