# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# GNU Wget of a Debian or Ubuntu release. Debian links it with GnuTLS.

ARG CLIENT_DEBIAN_13_IMAGE=debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

FROM ${CLIENT_DEBIAN_13_IMAGE}
# The version is the one of the pinned release.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends wget \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0755 request.sh /client/request.sh
USER 65534:65534
ENTRYPOINT ["/client/request.sh"]
