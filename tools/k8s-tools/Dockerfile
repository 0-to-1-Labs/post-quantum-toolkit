# The Kubernetes tools of the tests (specs/04): kind, kubectl, and Helm, each one a release
# binary that is pinned by the SHA-256 checksum of its release, and the Docker CLI.
# The tests run this image with the Docker socket, so kind can make its node containers.
# No project image is built on this file.
#   docker build -f tools/k8s-tools/Dockerfile -t pqtk-k8s-tools:dev tools/k8s-tools
# The pin equals images/_shared/versions.env; a unit test checks that.

ARG SSH_HOST_DEBIAN13_IMAGE=debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

FROM ${SSH_HOST_DEBIAN13_IMAGE} AS fetch-amd64
# hadolint ignore=DL3020
ADD --checksum=sha256:aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d \
    https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 /fetch/kind
# hadolint ignore=DL3020
ADD --checksum=sha256:9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c \
    https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl /fetch/kubectl
# hadolint ignore=DL3020
ADD --checksum=sha256:d1c0278d46beab79582d7e50f5b3dc206944ba8e577cde618513fd07daa53983 \
    https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz /fetch/helm.tar.gz

FROM ${SSH_HOST_DEBIAN13_IMAGE} AS fetch-arm64
# hadolint ignore=DL3020
ADD --checksum=sha256:20022bee6cfcd5086cb7234d218e3454e6090022f2a8f55d1fa7fcf42c3867a2 \
    https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-arm64 /fetch/kind
# hadolint ignore=DL3020
ADD --checksum=sha256:da160b41491cc5c5e575d78bb665810fb900f70fad666d834094b24ec56d304f \
    https://dl.k8s.io/release/v1.37.3/bin/linux/arm64/kubectl /fetch/kubectl
# hadolint ignore=DL3020
ADD --checksum=sha256:df31cb61680ef728f82c770e5280dd565617bee6b039d37e85c677288be4bbb0 \
    https://get.helm.sh/helm-v4.3.2-linux-arm64.tar.gz /fetch/helm.tar.gz

FROM ${SSH_HOST_DEBIAN13_IMAGE}
# hadolint ignore=DL3008
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        docker-cli ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
# Both sets come into the build; the architecture of the image selects one.
COPY --from=fetch-amd64 /fetch /fetch/amd64
COPY --from=fetch-arm64 /fetch /fetch/arm64
RUN arch=$(dpkg --print-architecture) \
    && install -m 0755 "/fetch/$arch/kind" "/fetch/$arch/kubectl" /usr/local/bin/ \
    && tar -xzf "/fetch/$arch/helm.tar.gz" -C /fetch \
    && install -m 0755 "/fetch/linux-$arch/helm" /usr/local/bin/helm \
    && rm -rf /fetch \
    && kind version && kubectl version --client && helm version --short
ENV KUBECONFIG=/kube/config \
    HOME=/tmp
WORKDIR /work
