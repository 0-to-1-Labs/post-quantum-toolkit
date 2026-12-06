# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# Ruby net/http on the official Ruby image.

ARG RUBY_34_IMAGE=ruby:3.4-slim@sha256:d1495ff8630c2f86d61f9bda1b8951851f90274aa840c7e62e97876f7c4b3130

FROM ${RUBY_34_IMAGE}
COPY request.rb /client/request.rb
USER 65534:65534
ENTRYPOINT ["ruby", "/client/request.rb"]
