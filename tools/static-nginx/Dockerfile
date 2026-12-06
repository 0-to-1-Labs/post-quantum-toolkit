# The static nginx of method B (specs/03): unmodified nginx source with OpenSSL 3.5 linked
# into the binary. The system OpenSSL of the target host is not used and not changed.
# The build base is Ubuntu 22.04: it has the oldest C library of the three target
# distributions, so the binary runs on each of them.
#   docker build -f tools/static-nginx/Dockerfile -o type=local,dest=out tools/static-nginx
# gives out/pqtk-nginx-static-<nginx>-openssl-<openssl>-<arch>.tar.gz and its .sha256 file.
# The pin equals images/_shared/versions.env; a unit test checks that.
#
# The sources are pinned by SHA-256. Checked on 2026-12-06: the nginx archive has a good
# PGP signature of the key D6786CE303D9A9022998DC6CC8464D549AF75C0A (nginx.org/keys/pluknet.key),
# and the OpenSSL checksum equals the .sha256 file of the release.

ARG CLIENT_UBUNTU_2204_IMAGE=ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb

FROM ${CLIENT_UBUNTU_2204_IMAGE} AS build
ARG NGINX_VERSION=1.30.8
ARG OPENSSL_VERSION=3.5.10
# The versions come from the pinned base image and its package manager.
# hadolint ignore=DL3008
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential perl libpcre2-dev zlib1g-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# hadolint ignore=DL3020
ADD --checksum=sha256:f867314ada32e717b949930859656c48a72dc6657aec598db58af2f98a40e1c1 \
    https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz nginx.tar.gz
# hadolint ignore=DL3020
ADD --checksum=sha256:809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 \
    https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz openssl.tar.gz
# nginx builds the OpenSSL source itself and links it into the binary (--with-openssl).
# The C library, PCRE2, and zlib are the shared ones of the host; each target has them.
# Each pipe ends with the `grep` that is the check itself, so its result is the result.
# hadolint ignore=DL3003,DL4006
RUN tar -xzf nginx.tar.gz && tar -xzf openssl.tar.gz \
    && cd "nginx-${NGINX_VERSION}" \
    && ./configure --prefix=/opt/pqtk/nginx \
        --conf-path=/etc/pqtk-frontend/nginx.conf \
        --pid-path=/run/pqtk-frontend/nginx.pid \
        --lock-path=/run/pqtk-frontend/nginx.lock \
        --error-log-path=stderr \
        --http-log-path=/var/log/pqtk-frontend/access.log \
        --http-client-body-temp-path=/var/lib/pqtk-frontend/tmp/body \
        --http-proxy-temp-path=/var/lib/pqtk-frontend/tmp/proxy \
        --without-http_fastcgi_module --without-http_uwsgi_module --without-http_scgi_module \
        --with-http_ssl_module --with-http_v2_module --with-http_realip_module \
        --with-openssl="../openssl-${OPENSSL_VERSION}" --with-openssl-opt="no-shared no-tests" \
    && make -j"$(nproc)" \
    && make install DESTDIR=/stage \
    && /stage/opt/pqtk/nginx/sbin/nginx -V 2>&1 | grep "built with OpenSSL ${OPENSSL_VERSION}" \
    && ! ldd /stage/opt/pqtk/nginx/sbin/nginx | grep -E "libssl|libcrypto"
# hadolint ignore=DL3003
RUN name="pqtk-nginx-static-${NGINX_VERSION}-openssl-${OPENSSL_VERSION}-$(uname -m)" \
    && mkdir /out \
    && printf 'nginx %s\nopenssl %s\n' "${NGINX_VERSION}" "${OPENSSL_VERSION}" > /stage/opt/pqtk/nginx/VERSIONS \
    && tar -czf "/out/$name.tar.gz" --owner=0 --group=0 --sort=name --mtime="2026-12-06 00:00:00Z" \
        -C /stage opt/pqtk/nginx/sbin/nginx opt/pqtk/nginx/VERSIONS \
    && cd /out && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256"

FROM scratch
COPY --from=build /out/ /
