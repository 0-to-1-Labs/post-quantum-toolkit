# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# psql with libpq, from the official PostgreSQL image.

ARG POSTGRES_18_IMAGE=postgres:18@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328

FROM ${POSTGRES_18_IMAGE}
COPY --chmod=0755 request.sh /client/request.sh
USER 65534:65534
ENTRYPOINT ["/client/request.sh"]
