# The cluster audit (specs/04, Part 3): pqtk-audit and pqtk-probe in one image.
# Build it from the root of the repository:
#   docker build -f images/audit/Dockerfile -t pqtk-audit:dev .
# The pin equals images/_shared/versions.env; a unit test checks that.

ARG PYTHON_IMAGE=python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
ARG PROBE=pqtk-probe:dev

# hadolint ignore=DL3006
FROM ${PROBE} AS probe

FROM ${PYTHON_IMAGE}
COPY --from=probe /pqtk-probe /usr/local/bin/pqtk-probe
COPY python/pqtk_audit /app/pqtk_audit
ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 65532:65532
ENTRYPOINT ["python", "-m", "pqtk_audit.cli"]
