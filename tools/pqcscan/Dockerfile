# pqcscan (Anvil Secure, BSD-2-Clause), for the cross-check tests only (plan M2.10).
# It lists the groups that a server supports, with its own ClientHello code.
# The tests compare that list with the group that pqtk-probe negotiates.
# No project image holds this binary.
#   docker build -f tools/pqcscan/Dockerfile -t pqtk-pqcscan:dev tools/pqcscan
# The Rust image pin equals images/_shared/versions.env; a unit test checks that.
# The pqcscan commit is pinned here only.

ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915

FROM ${RUST_IMAGE} AS build
# The source is pinned by commit. git checks the content against the commit hash.
ARG PQCSCAN_REPO=https://github.com/anvilsecure/pqcscan
ARG PQCSCAN_COMMIT=fc74c8201e661de2f78e5cd98d14686164bab30f
# hadolint ignore=DL3018
RUN apk add --no-cache git musl-dev
WORKDIR /src
RUN git init -q . \
    && git fetch -q --depth 1 "${PQCSCAN_REPO}" "${PQCSCAN_COMMIT}" \
    && git checkout -q FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "${PQCSCAN_COMMIT}"
WORKDIR /src/pqcscan
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo install --locked --path . --root /out

FROM scratch
COPY --from=build /out/bin/pqcscan /pqcscan
USER 65534:65534
WORKDIR /out
ENTRYPOINT ["/pqcscan"]
