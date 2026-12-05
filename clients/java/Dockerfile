# One client of the compatibility harness (specs/05-client-compat-harness.md, "The first part").
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# The JDK `HttpClient` with the JDK's own TLS provider (JSSE).

ARG TEMURIN_IMAGE=eclipse-temurin:25-jdk@sha256:eb239215d8ac266fa3bee3a79b24274dcfb53ce7e762d24d2147685435b1aaec

FROM ${TEMURIN_IMAGE}
WORKDIR /client
COPY Request.java ./
RUN javac Request.java
USER 65534:65534
ENTRYPOINT ["java", "-cp", "/client", "Request"]
