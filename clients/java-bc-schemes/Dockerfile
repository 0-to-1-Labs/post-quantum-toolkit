# One client of the compatibility harness (specs/05-client-compat-harness.md, "The first part").
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# The JDK `HttpClient` with the Bouncy Castle providers (BC and BCJSSE) 1.87, and one
# setting: the client signature schemes, with the ML-DSA schemes first.
# `clients/java-bc` is the same client with default settings.
# The archives come from Maven Central; each one has a SHA-256 pin here.
# `ADD --checksum` downloads a file and checks it; hadolint rule DL3020 is for local files.

ARG TEMURIN_IMAGE=eclipse-temurin:25-jdk@sha256:eb239215d8ac266fa3bee3a79b24274dcfb53ce7e762d24d2147685435b1aaec

FROM ${TEMURIN_IMAGE}
ARG BC_VERSION=1.87
ARG BC_URL=https://repo1.maven.org/maven2/org/bouncycastle
WORKDIR /client
# hadolint ignore=DL3020
ADD --checksum=sha256:12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa \
    ${BC_URL}/bcprov-jdk18on/${BC_VERSION}/bcprov-jdk18on-${BC_VERSION}.jar bcprov.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:63319e1721859d4c97b11489457aae7823a4f88d70e49ac92058ebae04183ec7 \
    ${BC_URL}/bctls-jdk18on/${BC_VERSION}/bctls-jdk18on-${BC_VERSION}.jar bctls.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0 \
    ${BC_URL}/bcutil-jdk18on/${BC_VERSION}/bcutil-jdk18on-${BC_VERSION}.jar bcutil.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1 \
    ${BC_URL}/bcpkix-jdk18on/${BC_VERSION}/bcpkix-jdk18on-${BC_VERSION}.jar bcpkix.jar
RUN chmod 0644 /client/*.jar
COPY Request.java ./
RUN javac -cp "/client/*" Request.java
USER 65534:65534
ENTRYPOINT ["java", \
    "-Djdk.tls.client.SignatureSchemes=mldsa65,mldsa87,mldsa44,ecdsa_secp384r1_sha384,ecdsa_secp256r1_sha256,rsa_pss_rsae_sha384,rsa_pss_rsae_sha256", \
    "-cp", "/client:/client/*", "Request"]
