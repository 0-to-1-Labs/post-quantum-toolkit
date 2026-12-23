#!/bin/sh
# Install the Contour v1.33.8 Gateway provisioner. Its manifest is pinned by SHA-256
# (2026-12-06) and holds the Gateway API CRDs that Contour supports (bundle v1.3.0).
set -eu
url=https://raw.githubusercontent.com/projectcontour/contour/v1.33.8/examples/render/contour-gateway-provisioner.yaml
curl -fsSL -o /tmp/contour.yaml "$url"
echo "82cc788e5646515b44e042b94865d710f5773fe7843cf8065b3687e42575de71  /tmp/contour.yaml" | sha256sum -c - >/dev/null
kubectl apply --server-side -f /tmp/contour.yaml >/dev/null
kubectl -n projectcontour rollout status deployment/contour-gateway-provisioner --timeout=300s
kubectl apply -f "$(dirname "$0")/gatewayclass.yaml"
