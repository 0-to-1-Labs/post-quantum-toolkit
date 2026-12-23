#!/bin/sh
# Install the Gateway API CRDs v1.7.0 (standard channel). The manifest of the release is
# pinned by its SHA-256 (2026-12-06).
set -eu
url=https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
curl -fsSL -o /tmp/gateway-api.yaml "$url"
echo "4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1  /tmp/gateway-api.yaml" | sha256sum -c - >/dev/null
kubectl apply --server-side -f /tmp/gateway-api.yaml >/dev/null
