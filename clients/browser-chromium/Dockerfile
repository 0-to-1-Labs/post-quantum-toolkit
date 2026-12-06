# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# A headless browser of the Playwright image: chromium.

ARG PLAYWRIGHT_IMAGE=mcr.microsoft.com/playwright/python:v1.65.3-noble@sha256:480ed4660a817474a498c4d4f8cd58871a6d4354e57aa048d8ed53c3f2cc17f6

FROM ${PLAYWRIGHT_IMAGE}
# The image has the browsers and no Python package. The package has the version of the
# image, and it is pinned by hash. Ubuntu marks its Python as managed by the system.
COPY requirements.txt /client/requirements.txt
RUN pip install --no-cache-dir --break-system-packages --require-hashes \
        -r /client/requirements.txt
COPY request.py /client/request.py
ENV HOME=/tmp
USER 65534:65534
ENTRYPOINT ["python3", "/client/request.py", "chromium"]
