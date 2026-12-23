#!/bin/sh
# Install Envoy Gateway v1.10.0 with its Helm chart. The chart holds the Gateway API CRDs.
set -eu
helm install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.0 \
    -n envoy-gateway-system --create-namespace --wait --timeout 300s
kubectl apply -f "$(dirname "$0")/gatewayclass.yaml"
