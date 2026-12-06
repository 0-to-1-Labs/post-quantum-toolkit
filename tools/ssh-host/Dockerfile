# A test host for the SSH playbooks and roles (specs/07): one distribution with
# systemd as the first process, the OpenSSH server of the distribution, Python
# for Ansible, and a user `admin` with sudo. The test installs a public key at
# run time; no key is in this file or in the repository.
# systemd needs a privileged container. No project image is built on this file.
#   docker build -f tools/ssh-host/Dockerfile --build-arg BASE=<pin> -t pqtk-ssh-host:dev-<name> tools/ssh-host
# The pin equals images/_shared/versions.env; a unit test checks that.

ARG SSH_HOST_DEBIAN13_IMAGE=debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG BASE=${SSH_HOST_DEBIAN13_IMAGE}

FROM ${BASE}
# The package versions come from the pinned base image and its package manager.
# hadolint finds no `clean all` in a branch of the `if`: DL3032 and DL3040 are false here.
# hadolint ignore=DL3008,DL3032,DL3033,DL3040,DL3041
RUN if command -v apt-get >/dev/null; then \
        apt-get update \
        && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            systemd systemd-sysv openssh-server openssh-client python3 sudo \
        && rm -rf /var/lib/apt/lists/*; \
    elif command -v dnf >/dev/null; then \
        dnf install -y systemd openssh-server openssh-clients python3 sudo shadow-utils \
            crypto-policies-scripts \
        && dnf clean all; \
    else \
        yum install -y systemd openssh-server openssh-clients python3 sudo shadow-utils \
        && yum clean all; \
    fi \
    && useradd -m -s /bin/sh admin \
    && echo 'admin ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/admin \
    && chmod 0440 /etc/sudoers.d/admin \
    && install -d -m 0700 -o admin -g admin /home/admin/.ssh \
    && { systemctl enable ssh || systemctl enable sshd; } \
    && chmod u+rw /etc/shadow
# The last line: the Red Hat family has mode 000 on /etc/shadow. The AppArmor profile
# `unix-chkpwd` of an Ubuntu Docker host then refuses the PAM helper, and each login
# fails with "Access denied ... by PAM account configuration" (tested 2026-12-05).
COPY --chmod=0755 init.sh /usr/local/sbin/pqtk-test-init
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/local/sbin/pqtk-test-init"]
