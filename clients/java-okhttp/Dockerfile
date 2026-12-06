# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# OkHttp 5 on the JDK. OkHttp uses the TLS provider of the JDK.
# Each jar comes from Maven Central and is pinned by its SHA-256 checksum.

ARG TEMURIN_IMAGE=eclipse-temurin:25-jdk@sha256:eb239215d8ac266fa3bee3a79b24274dcfb53ce7e762d24d2147685435b1aaec

FROM ${TEMURIN_IMAGE}
ARG MAVEN_URL=https://repo1.maven.org/maven2
WORKDIR /client
# hadolint ignore=DL3020
ADD --checksum=sha256:4039527bd1f2e40b66e20b0e52c689cf56074b938ea02678141495f5160f1047 \
    ${MAVEN_URL}/com/squareup/okhttp3/okhttp-jvm/5.5.1/okhttp-jvm-5.5.1.jar okhttp-jvm-5.5.1.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:b97b640557a650d15411f2be29aef558c4e422a83653cb18ba494311dbed18be \
    ${MAVEN_URL}/com/squareup/okio/okio-jvm/3.18.1/okio-jvm-3.18.1.jar okio-jvm-3.18.1.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:ace2a10dc8e2d5fd34925ecac03e4988b2c0f851650c94b8cef49ba1bd111478 \
    ${MAVEN_URL}/org/jetbrains/annotations/13.0/annotations-13.0.jar annotations-13.0.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:263bdc679e1f62012db7b091796279b6d71cf36f4797a98ff1ace05835f201c8 \
    ${MAVEN_URL}/org/jetbrains/kotlin/kotlin-stdlib/2.1.21/kotlin-stdlib-2.1.21.jar kotlin-stdlib-2.1.21.jar
RUN chmod 0644 /client/*.jar
COPY Request.java ./
RUN javac -cp "/client/*" Request.java
USER 65534:65534
ENTRYPOINT ["java", "-cp", "/client:/client/*", "Request"]
