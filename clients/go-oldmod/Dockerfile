# One client of the compatibility harness (specs/05-client-compat-harness.md, "The first part").
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# Go `net/http` with `crypto/tls`.

ARG GOLANG_IMAGE=golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280

FROM ${GOLANG_IMAGE}
WORKDIR /client
COPY main.go go.mod ./
# `GOTOOLCHAIN=local`: the compiler of the base image, never a download of another one.
# go.mod of this client says `go 1.22`, as in a module that nobody updated.
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go build -o /client/request .
USER 65534:65534
ENTRYPOINT ["/client/request"]
