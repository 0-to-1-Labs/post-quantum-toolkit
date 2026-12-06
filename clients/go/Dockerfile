# One client of the compatibility harness (specs/05-client-compat-harness.md, "The first part").
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# Go `net/http` with `crypto/tls`.

ARG GOLANG_IMAGE=golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280

FROM ${GOLANG_IMAGE}
WORKDIR /client
COPY main.go go.mod ./
# `GOTOOLCHAIN=local`: the compiler of the base image, never a download of another one.
# The `go` line of go.mod sets the defaults of the program: with a line older than 1.24,
# crypto/tls offers no hybrid group, whatever the compiler (tested 2026-12-06; the client
# `go-oldmod` shows it). Here the line follows the compiler, as in a module that is kept current.
# The pipe has `sed` at its end only; a failure of `go env` gives an empty version, and
# `go mod edit` then stops the build.
# hadolint ignore=DL4006
RUN GOTOOLCHAIN=local go mod edit -go="$(go env GOVERSION | sed 's/^go\([0-9]*\.[0-9]*\).*/\1/')" \
    && CGO_ENABLED=0 GOTOOLCHAIN=local go build -o /client/request .
USER 65534:65534
ENTRYPOINT ["/client/request"]
