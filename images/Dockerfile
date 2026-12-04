# The proxy images and the probe image. Each proxy image is a thin layer on
# the official image: the probe, profiles.toml, the entrypoint, and a template.
# Build context: the repository root.
#   docker build -f images/Dockerfile --target nginx -t dk-nginx:dev .
# Targets: `probe` (the static probe binary alone), `nginx`, `haproxy`,
# `caddy`, and `envoy`.
# The other release line of a proxy takes a build argument, for example:
#   --build-arg NGINX_IMAGE=<the NGINX_STABLE_IMAGE pin>
# The pins equal images/_shared/versions.env; a unit test checks that.
# Tested on linux/arm64 and linux/amd64.

ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915
ARG NGINX_IMAGE=nginx:mainline@sha256:6a3df739b6312289e87d70947d900669c1b3087474ece5814b9c01bbf2e6dde3
ARG HAPROXY_IMAGE=haproxy:3.3@sha256:2aefaa367bd4e2f4498733c5a4aeda0cdf90f6d66af228328e968f7cafe77540
ARG CADDY_IMAGE=caddy:2@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b
ARG ENVOY_IMAGE=envoyproxy/envoy:v1.39-latest@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed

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
    && /dk-probe profile compat \
    && mkdir /acme

# -- The probe alone, for tests and for other images. -----------------------
FROM scratch AS probe
COPY --from=probe-build /dk-probe /dk-probe
COPY LICENSE /LICENSE
USER 65534:65534
ENTRYPOINT ["/dk-probe"]

# Every proxy image gets the same three additions: the probe, the shared
# files (license, profiles.toml, the entrypoint library), and its own
# template and entrypoint.

# -- dk-nginx ---------------------------------------------------------------
FROM ${NGINX_IMAGE} AS nginx
COPY --from=probe-build /dk-probe /usr/local/bin/dk-probe
COPY LICENSE profiles.toml images/_shared/dk-lib.sh /usr/share/dk/
COPY images/nginx/nginx.conf.template /etc/dk/nginx.conf.template
COPY --chmod=0755 images/nginx/entrypoint.sh /usr/local/bin/dk-entrypoint
# Every image runs as uid 101 and binds a port above 1024.
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/dk-entrypoint"]

# -- dk-haproxy -------------------------------------------------------------
FROM ${HAPROXY_IMAGE} AS haproxy
COPY --from=probe-build /dk-probe /usr/local/bin/dk-probe
COPY LICENSE profiles.toml images/_shared/dk-lib.sh /usr/share/dk/
COPY images/haproxy/haproxy.cfg.template /etc/dk/haproxy.cfg.template
COPY --chmod=0755 images/haproxy/entrypoint.sh /usr/local/bin/dk-entrypoint
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/dk-entrypoint"]
CMD []

# -- dk-caddy ---------------------------------------------------------------
FROM ${CADDY_IMAGE} AS caddy
COPY --from=probe-build /dk-probe /usr/local/bin/dk-probe
COPY LICENSE profiles.toml images/_shared/dk-lib.sh /usr/share/dk/
COPY images/caddy/Caddyfile.template /etc/dk/Caddyfile.template
COPY --chmod=0755 images/caddy/entrypoint.sh /usr/local/bin/dk-entrypoint
# Caddy keeps its state under these directories. The image user can write to /tmp only.
ENV XDG_CONFIG_HOME=/tmp/dk/config \
    XDG_DATA_HOME=/tmp/dk/data
# The ACME directory (DK_ACME=on). A named volume mounted here gets this owner.
COPY --chown=101:101 --from=probe-build /acme /acme
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/dk-entrypoint"]
CMD []

# -- dk-envoy ---------------------------------------------------------------
FROM ${ENVOY_IMAGE} AS envoy
COPY --from=probe-build /dk-probe /usr/local/bin/dk-probe
COPY LICENSE profiles.toml images/_shared/dk-lib.sh /usr/share/dk/
COPY images/envoy/envoy.yaml.template /etc/dk/envoy.yaml.template
COPY --chmod=0755 images/envoy/entrypoint.sh /usr/local/bin/dk-entrypoint
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/dk-entrypoint"]
CMD []
