# One client of the compatibility harness (specs/05-client-compat-harness.md, "The first part").
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# Python `ssl` with `urllib`, on the official image (Debian 13, OpenSSL 3.5).

ARG PYTHON_IMAGE=python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604

FROM ${PYTHON_IMAGE}
COPY request.py /client/request.py
USER 65534:65534
ENTRYPOINT ["python", "-I", "/client/request.py"]
