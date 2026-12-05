# The proxy images and the probe image. Each proxy image is a thin layer on
# the official image: the probe, profiles.toml, the entrypoint, and a template.
# Build context: the repository root.
#   docker build -f images/Dockerfile --target nginx -t pqtk-nginx:dev .
# Targets: `probe` and `monitor` (one static binary each, in an empty image),
# `nginx`, `haproxy`, `caddy`, and `envoy`, and the FIPS variants `nginx-fips`
# and `haproxy-fips`.
# The other release line of a proxy takes a build argument, for example:
#   --build-arg NGINX_IMAGE=<the NGINX_STABLE_IMAGE pin>
# The pins equal images/_shared/versions.env; a unit test checks that.
# Tested on linux/arm64 and linux/amd64.

ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915
ARG NGINX_IMAGE=nginx:mainline@sha256:6a3df739b6312289e87d70947d900669c1b3087474ece5814b9c01bbf2e6dde3
ARG HAPROXY_IMAGE=haproxy:3.3@sha256:2aefaa367bd4e2f4498733c5a4aeda0cdf90f6d66af228328e968f7cafe77540
ARG CADDY_IMAGE=caddy:2@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b
ARG ENVOY_IMAGE=envoyproxy/envoy:v1.39-latest@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# The source of the FIPS module: the archive that the security policy of CMVP
# certificate 5586 names. A new version needs a new certificate; a person
# changes these two values together.
ARG OPENSSL_FIPS_VERSION=3.5.9
ARG OPENSSL_FIPS_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a

# -- Build the probe. Alpine gives a static musl binary. --------------------
FROM ${RUST_IMAGE} AS probe-build
WORKDIR /src
COPY Cargo.toml Cargo.lock profiles.toml ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p pqtk-probe -p pqtk-monitor \
    && cp target/release/pqtk-probe target/release/pqtk-monitor / \
    && /pqtk-monitor --version \
    && /pqtk-probe --version \
    && /pqtk-probe profile compat \
    && mkdir /acme

# -- The probe alone, for tests and for other images. -----------------------
FROM scratch AS probe
COPY --from=probe-build /pqtk-probe /pqtk-probe
COPY LICENSE /LICENSE
USER 65534:65534
ENTRYPOINT ["/pqtk-probe"]

# -- The monitor: a static binary in an empty image. --------------------------
# It reads an access log file and serves Prometheus metrics. The store goes to
# a volume at /data. Port 9145 is the metrics endpoint.
FROM scratch AS monitor
COPY --from=probe-build /pqtk-monitor /pqtk-monitor
COPY LICENSE /LICENSE
USER 65534:65534
EXPOSE 9145
ENTRYPOINT ["/pqtk-monitor"]

# -- The FIPS module (IMG-R32). -------------------------------------------------
# The OpenSSL FIPS Provider, built from the unmodified source archive with the
# commands of the security policy, section 11.1. Only fips.so leaves this stage,
# with a marker file: the module version, then the SHA-256 of fips.so.
FROM ${DEBIAN_IMAGE} AS fips-module
ARG OPENSSL_FIPS_VERSION
ARG OPENSSL_FIPS_SHA256
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates curl perl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL -o openssl.tar.gz \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_FIPS_VERSION}/openssl-${OPENSSL_FIPS_VERSION}.tar.gz" \
    && echo "${OPENSSL_FIPS_SHA256}  openssl.tar.gz" > openssl.tar.gz.sha256 \
    && sha256sum -c openssl.tar.gz.sha256 \
    && tar -xzf openssl.tar.gz --strip-components=1 \
    && ./Configure enable-fips \
    && make -j"$(nproc)" \
    && cp providers/fips.so /fips.so \
    && sha256sum /fips.so > /fips.so.sha256 \
    && read -r sum _ < /fips.so.sha256 \
    && printf '%s\n' "${OPENSSL_FIPS_VERSION}" "$sum" > /fips-module

# Every proxy image gets the same three additions: the probe, the shared
# files (license, profiles.toml, the entrypoint library), and its own
# template and entrypoint.

# -- pqtk-nginx ---------------------------------------------------------------
FROM ${NGINX_IMAGE} AS nginx
COPY --from=probe-build /pqtk-probe /usr/local/bin/pqtk-probe
COPY LICENSE profiles.toml images/_shared/pqtk-lib.sh /usr/share/pqtk/
COPY images/nginx/nginx.conf.template /etc/pqtk/nginx.conf.template
COPY --chmod=0755 images/nginx/entrypoint.sh /usr/local/bin/pqtk-entrypoint
# Every image runs as uid 101 and binds a port above 1024.
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/pqtk-entrypoint"]

# -- pqtk-nginx, FIPS variant (IMG-R20) ---------------------------------------
# The standard image plus the module, an OpenSSL config, and a marker file.
# The entrypoint installs the module at each start (pqtk-lib.sh, pqtk_fips).
FROM nginx AS nginx-fips
USER 0:0
RUN --mount=type=bind,from=fips-module,source=/fips.so,target=/mnt/fips.so \
    modules=$(openssl version -m) && modules=${modules#*\"} \
    && install -m 0644 /mnt/fips.so "${modules%\"*}/fips.so"
COPY --from=fips-module /fips-module /usr/share/pqtk/fips-module
COPY images/_shared/openssl-fips.cnf /etc/pqtk/openssl-fips.cnf
USER 101:101

# -- pqtk-haproxy -------------------------------------------------------------
FROM ${HAPROXY_IMAGE} AS haproxy
COPY --from=probe-build /pqtk-probe /usr/local/bin/pqtk-probe
COPY LICENSE profiles.toml images/_shared/pqtk-lib.sh /usr/share/pqtk/
COPY images/haproxy/haproxy.cfg.template /etc/pqtk/haproxy.cfg.template
COPY --chmod=0755 images/haproxy/entrypoint.sh /usr/local/bin/pqtk-entrypoint
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/pqtk-entrypoint"]
CMD []

# -- pqtk-haproxy, FIPS variant (IMG-R20) ---------------------------------------
# The standard image plus the module, an OpenSSL config, and a marker file.
# The entrypoint installs the module at each start (pqtk-lib.sh, pqtk_fips).
FROM haproxy AS haproxy-fips
USER 0:0
RUN --mount=type=bind,from=fips-module,source=/fips.so,target=/mnt/fips.so \
    modules=$(openssl version -m) && modules=${modules#*\"} \
    && install -m 0644 /mnt/fips.so "${modules%\"*}/fips.so"
COPY --from=fips-module /fips-module /usr/share/pqtk/fips-module
COPY images/_shared/openssl-fips.cnf /etc/pqtk/openssl-fips.cnf
USER 101:101

# -- pqtk-caddy ---------------------------------------------------------------
FROM ${CADDY_IMAGE} AS caddy
COPY --from=probe-build /pqtk-probe /usr/local/bin/pqtk-probe
COPY LICENSE profiles.toml images/_shared/pqtk-lib.sh /usr/share/pqtk/
COPY images/caddy/Caddyfile.template /etc/pqtk/Caddyfile.template
COPY --chmod=0755 images/caddy/entrypoint.sh /usr/local/bin/pqtk-entrypoint
# Caddy keeps its state under these directories. The image user can write to /tmp only.
ENV XDG_CONFIG_HOME=/tmp/pqtk/config \
    XDG_DATA_HOME=/tmp/pqtk/data
# The ACME directory (PQTK_ACME=on). A named volume mounted here gets this owner.
COPY --chown=101:101 --from=probe-build /acme /acme
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/pqtk-entrypoint"]
CMD []

# -- pqtk-envoy ---------------------------------------------------------------
FROM ${ENVOY_IMAGE} AS envoy
COPY --from=probe-build /pqtk-probe /usr/local/bin/pqtk-probe
COPY LICENSE profiles.toml images/_shared/pqtk-lib.sh /usr/share/pqtk/
COPY images/envoy/envoy.yaml.template /etc/pqtk/envoy.yaml.template
COPY --chmod=0755 images/envoy/entrypoint.sh /usr/local/bin/pqtk-entrypoint
USER 101:101
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/pqtk-entrypoint"]
CMD []
