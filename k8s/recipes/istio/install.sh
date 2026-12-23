#!/bin/sh
# Install Istio 1.32.1 (the control plane only) from the charts of its release archive.
# The archive is pinned by the SHA-256 of the release (2026-12-06). The Helm index of
# Istio had no chart of 1.32.1 on that day.
# Arguments: more arguments for the Helm install of istiod, for example -f pq-values.yaml.
set -eu
sh "$(dirname "$0")/../_shared/gateway-api.sh"
arch=$(dpkg --print-architecture)
case $arch in
    amd64) sum=8bacf029d2aa34503d0af3ed90e4fb1d2721d461840aa4557c0e858a0e3abb50 ;;
    arm64) sum=5cdd3f823ed25381c8d0277b159e2b3763f2176c9ad1527957bcd1f776d6a7e0 ;;
    *) echo "no Istio archive for $arch" >&2; exit 1 ;;
esac
if [ ! -d /tmp/istio-1.32.1 ]; then
    curl -fsSL -o /tmp/istio.tar.gz \
        "https://github.com/istio/istio/releases/download/1.32.1/istio-1.32.1-linux-$arch.tar.gz"
    echo "$sum  /tmp/istio.tar.gz" | sha256sum -c - >/dev/null
    tar -xzf /tmp/istio.tar.gz -C /tmp
fi
charts=/tmp/istio-1.32.1/manifests/charts
helm upgrade --install istio-base "$charts/base" -n istio-system --create-namespace --wait --timeout 300s
helm upgrade --install istiod "$charts/istio-control/istio-discovery" -n istio-system \
    --wait --timeout 400s "$@"
