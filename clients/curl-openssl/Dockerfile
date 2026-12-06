# One client of the compatibility harness (specs/05-client-compat-harness.md, "The first part").
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# curl with OpenSSL 3.5, from the official nginx image (Debian 13).

ARG NGINX_IMAGE=nginx:mainline@sha256:6a3df739b6312289e87d70947d900669c1b3087474ece5814b9c01bbf2e6dde3

FROM ${NGINX_IMAGE}
# A plain Debian or Ubuntu base has no curl. The version is the one of the pinned release.
# hadolint ignore=DL3008
RUN command -v curl >/dev/null || { apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*; }
COPY --chmod=0755 request.sh /client/request.sh
USER 65534:65534
ENTRYPOINT ["/client/request.sh"]
