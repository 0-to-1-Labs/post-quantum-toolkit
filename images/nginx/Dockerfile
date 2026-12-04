# dk-nginx: a thin layer on the official nginx image.
# Build context: the repository root.
#   docker build -f images/nginx/Dockerfile --target nginx -t dk-nginx:dev .
# Targets: `probe` (the static probe binary alone) and `nginx` (the image).
# The pins equal images/_shared/versions.env; a unit test checks that.
# Tested on linux/arm64 and linux/amd64.

ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915
ARG NGINX_IMAGE=nginx:mainline@sha256:6a3df739b6312289e87d70947d900669c1b3087474ece5814b9c01bbf2e6dde3

# -- Build the probe. Alpine gives a static musl binary. --------------------
FROM ${RUST_IMAGE} AS probe-build
WORKDIR /src
COPY Cargo.toml Cargo.lock profiles.toml ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p dk-probe \
    && cp target/release/dk-probe /dk-probe \
    && /dk-probe --version \
    && /dk-probe profile compat

# -- The probe alone, for tests and for other images. -----------------------
FROM scratch AS probe
COPY --from=probe-build /dk-probe /dk-probe
COPY LICENSE /LICENSE
USER 65534:65534
ENTRYPOINT ["/dk-probe"]

# -- dk-nginx ---------------------------------------------------------------
FROM ${NGINX_IMAGE} AS nginx
COPY --from=probe-build /dk-probe /usr/local/bin/dk-probe
COPY LICENSE profiles.toml /usr/share/dk/
COPY images/nginx/nginx.conf.template /etc/dk/nginx.conf.template
COPY --chmod=0755 images/nginx/entrypoint.sh /usr/local/bin/dk-entrypoint

ENV DK_PROFILE=compat \
    DK_LISTEN=8443 \
    DK_CERT=/certs/tls.crt \
    DK_KEY=/certs/tls.key \
    DK_SELFTEST=on

# The `nginx` user of the official image. The image binds a port above 1024.
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/local/bin/dk-entrypoint"]
