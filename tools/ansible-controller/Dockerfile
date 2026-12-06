# The Ansible controller of the SSH tests (specs/07): ansible-core and the
# OpenSSH client of Debian 13, and the probe for the outside check.
# The test mounts the playbooks; no playbook and no key is in this image.
# No project image is built on this file.
#   docker build -f tools/ansible-controller/Dockerfile -t pqtk-ansible:dev tools/ansible-controller
# The pin equals images/_shared/versions.env; a unit test checks that.

ARG SSH_HOST_DEBIAN13_IMAGE=debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG PROBE=pqtk-probe:dev

# hadolint ignore=DL3006
FROM ${PROBE} AS probe

FROM ${SSH_HOST_DEBIAN13_IMAGE}
# hadolint ignore=DL3008
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ansible-core openssh-client python3-jsonschema \
    && rm -rf /var/lib/apt/lists/* \
    && ansible --version
COPY --from=probe /pqtk-probe /usr/local/bin/pqtk-probe
ENV ANSIBLE_HOST_KEY_CHECKING=False \
    ANSIBLE_NOCOLOR=1 \
    ANSIBLE_LOCAL_TEMP=/tmp/ansible \
    HOME=/tmp
WORKDIR /work
