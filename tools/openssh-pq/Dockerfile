# OpenSSH 10.6 or later, for the SSH host key tests only (PRB-R22).
# OpenSSH 10.6 enabled the composite host key type ssh-mldsa44-ed25519. The
# pinned linuxserver images hold OpenSSH 10.3, which has no such type.
# Alpine edge is a rolling release: the digest pin fixes the base, and the test
# asserts the OpenSSH version that the package manager gives.
# No project image is built on this file.
#   docker build -f tools/openssh-pq/Dockerfile -t pqtk-openssh-pq:dev tools/openssh-pq
# The pin equals images/_shared/versions.env; a unit test checks that.

ARG ALPINE_EDGE_IMAGE=alpine:edge@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83

FROM ${ALPINE_EDGE_IMAGE}
# hadolint ignore=DL3018
RUN apk add --no-cache openssh \
    && ssh-keygen -A \
    && test -f /etc/ssh/ssh_host_mldsa44_ed25519_key
EXPOSE 2222
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e", "-p", "2222"]
