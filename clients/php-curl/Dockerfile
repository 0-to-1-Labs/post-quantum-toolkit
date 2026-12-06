# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# PHP with its curl extension, on the official PHP image.

ARG PHP_84_IMAGE=php:8.4-cli@sha256:150f2510d8d74a01a9dffa2fcaf1ec59050b9b8d6cf5c29ffa32b668f4fa0f01

FROM ${PHP_84_IMAGE}
COPY request.php /client/request.php
USER 65534:65534
ENTRYPOINT ["php", "/client/request.php"]
