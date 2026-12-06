# A test host for the VPN playbooks (specs/12): Debian 13 with systemd, sshd, Python for
# Ansible, a user `admin` with sudo, and the VPN software of the release: WireGuard tools,
# strongSwan with swanctl, and OpenVPN. The test makes each key at run time; no key is in
# this file or in the repository.
# The container is privileged: systemd needs it, and a tunnel needs the network of the kernel.
# No project image is built on this file.
#   docker build -f tools/vpn-host/Dockerfile -t pqtk-vpn-host:dev tools/vpn-host
# The pin equals images/_shared/versions.env; a unit test checks that.

ARG SSH_HOST_DEBIAN13_IMAGE=debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

FROM ${SSH_HOST_DEBIAN13_IMAGE}
# The package versions come from the pinned base image and its package manager.
# hadolint ignore=DL3008
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv openssh-server openssh-client python3 sudo \
        iproute2 iputils-ping wireguard-tools \
        strongswan-swanctl charon-systemd libstrongswan-extra-plugins \
        openvpn openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/sh admin \
    && echo 'admin ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/admin \
    && chmod 0440 /etc/sudoers.d/admin \
    && install -d -m 0700 -o admin -g admin /home/admin/.ssh \
    && systemctl enable ssh
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
