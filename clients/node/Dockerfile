# One client of the compatibility harness (specs/05-client-compat-harness.md, "The first part").
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# Node.js `https`, with the OpenSSL that Node.js holds.

ARG NODE_IMAGE=node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54

FROM ${NODE_IMAGE}
COPY request.js /client/request.js
USER 65534:65534
ENTRYPOINT ["node", "/client/request.js"]
