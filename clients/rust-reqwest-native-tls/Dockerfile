# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# Rust reqwest with native-tls. Cargo.lock pins each crate.

ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915

FROM ${RUST_IMAGE}
# native-tls links the OpenSSL of Alpine. A musl program links it only with dynamic linking.
# hadolint ignore=DL3018
RUN apk add --no-cache openssl-dev pkgconfig
ENV RUSTFLAGS="-C target-feature=-crt-static"
WORKDIR /client
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
RUN cargo build --release --locked \
    && cp target/release/request /client/request \
    && rm -rf target /usr/local/cargo/registry
USER 65534:65534
ENTRYPOINT ["/client/request"]
