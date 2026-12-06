# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# Netty 4.2 with netty-tcnative: the TLS library is BoringSSL, not the JDK provider.
# Each jar comes from Maven Central and is pinned by its SHA-256 checksum.

ARG TEMURIN_IMAGE=eclipse-temurin:25-jdk@sha256:eb239215d8ac266fa3bee3a79b24274dcfb53ce7e762d24d2147685435b1aaec

FROM ${TEMURIN_IMAGE}
ARG MAVEN_URL=https://repo1.maven.org/maven2
WORKDIR /client
# hadolint ignore=DL3020
ADD --checksum=sha256:4b3420b8a0e3928838895749af250fac3454b61ec48a95434345f815e7205b09 \
    ${MAVEN_URL}/io/netty/netty-buffer/4.2.21.Final/netty-buffer-4.2.21.Final.jar netty-buffer-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:319f70f98ab52c27c3a46c1fd8f0f32746b7bab39bf7e3f126f2c3f2d0ab9b23 \
    ${MAVEN_URL}/io/netty/netty-codec-base/4.2.21.Final/netty-codec-base-4.2.21.Final.jar netty-codec-base-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:0c2d4fd7e91aa5f15c5d4e91b6f3bfe8881a16f0260c9e82d1383f5453293974 \
    ${MAVEN_URL}/io/netty/netty-codec-compression/4.2.21.Final/netty-codec-compression-4.2.21.Final.jar netty-codec-compression-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:fb61bba9877867424d20b188dd6cf77bed14e82e1622a19be05d45886f4124ce \
    ${MAVEN_URL}/io/netty/netty-codec-http/4.2.21.Final/netty-codec-http-4.2.21.Final.jar netty-codec-http-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:7c501587b9496b79cc65822a4cf53b07b5067ebac9533b8484524b94ab182c74 \
    ${MAVEN_URL}/io/netty/netty-common/4.2.21.Final/netty-common-4.2.21.Final.jar netty-common-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:dc1cf3063224ab6d5468f51ec3a064839e993eb47e324c2de546c79052e5b051 \
    ${MAVEN_URL}/io/netty/netty-handler/4.2.21.Final/netty-handler-4.2.21.Final.jar netty-handler-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:3ba53c71a41248f10cd49e27d3d969903f327353c8bf218e378ca902b89c6abd \
    ${MAVEN_URL}/io/netty/netty-resolver/4.2.21.Final/netty-resolver-4.2.21.Final.jar netty-resolver-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:682c1d320801bc288706af33881c00778ecbf213a75c58f9c1ddbf55f96ca74a \
    ${MAVEN_URL}/io/netty/netty-tcnative-boringssl-static/2.0.86.Final/netty-tcnative-boringssl-static-2.0.86.Final-linux-aarch_64.jar netty-tcnative-boringssl-static-2.0.86.Final-linux-aarch_64.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:b0c249089701effef810f598c3f1386db9087dcf8a9bcea724059556961f51d9 \
    ${MAVEN_URL}/io/netty/netty-tcnative-boringssl-static/2.0.86.Final/netty-tcnative-boringssl-static-2.0.86.Final-linux-x86_64.jar netty-tcnative-boringssl-static-2.0.86.Final-linux-x86_64.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:87eb91f5d972866b34995e513e1921909d072ee3e7678ee8facd056e709858d1 \
    ${MAVEN_URL}/io/netty/netty-tcnative-boringssl-static/2.0.86.Final/netty-tcnative-boringssl-static-2.0.86.Final.jar netty-tcnative-boringssl-static-2.0.86.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:432289cd177068c68a1850e42a66d63f51af1c75ebccd7404bb26d5da35be042 \
    ${MAVEN_URL}/io/netty/netty-tcnative-classes/2.0.86.Final/netty-tcnative-classes-2.0.86.Final.jar netty-tcnative-classes-2.0.86.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:47836e5fffa2e4aca994c5e31f992a12df2511a8be697d9bf104ac8c8df51459 \
    ${MAVEN_URL}/io/netty/netty-transport-native-unix-common/4.2.21.Final/netty-transport-native-unix-common-4.2.21.Final.jar netty-transport-native-unix-common-4.2.21.Final.jar
# hadolint ignore=DL3020
ADD --checksum=sha256:3bfe0b8feba613aba673b97a865073d57b07fd15aef1380800180ea02cf41ce4 \
    ${MAVEN_URL}/io/netty/netty-transport/4.2.21.Final/netty-transport-4.2.21.Final.jar netty-transport-4.2.21.Final.jar
RUN chmod 0644 /client/*.jar
COPY Request.java ./
RUN javac -cp "/client/*" Request.java
USER 65534:65534
ENTRYPOINT ["java", "-cp", "/client:/client/*", "Request"]
