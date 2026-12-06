# A test host for the distro remediation (specs/03): one of Debian 12, Ubuntu 22.04, and
# Ubuntu 24.04 with systemd, sshd, Python for Ansible, a user `admin` with sudo, and the
# stock nginx of the release. `RUNTIME` adds a container runtime: podman, docker, or none.
# The test makes each key and certificate at run time; none is in this file.
# The container is privileged: systemd, a nested container, and nftables need it.
# No project image is built on this file.
#   docker build -f tools/distro-host/Dockerfile --build-arg BASE=<pin> -t pqtk-distro-host:dev-<name> tools/distro-host
# The pin equals images/_shared/versions.env; a unit test checks that.

ARG CLIENT_DEBIAN_12_IMAGE=debian:12@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75
ARG BASE=${CLIENT_DEBIAN_12_IMAGE}

FROM ${BASE}
ARG RUNTIME=podman
# The package versions come from the pinned base image and its package manager.
# hadolint ignore=DL3008
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv openssh-server openssh-client python3 sudo \
        nginx openssl ssl-cert curl ca-certificates iproute2 dbus \
    && case "$RUNTIME" in \
        podman) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends podman ;; \
        docker) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker.io ;; \
        none) ;; \
        *) echo "RUNTIME must be podman, docker, or none" >&2; exit 1 ;; \
    esac \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/sh admin \
    && echo 'admin ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/admin \
    && chmod 0440 /etc/sudoers.d/admin \
    && install -d -m 0700 -o admin -g admin /home/admin/.ssh \
    && systemctl enable ssh nginx
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
