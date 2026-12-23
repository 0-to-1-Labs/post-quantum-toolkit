#!/bin/sh
# Install NGINX Gateway Fabric v2.9.1 with its Helm chart. The recipe needs the snippets
# feature, which is off by default.
set -eu
sh "$(dirname "$0")/../_shared/gateway-api.sh"
helm install ngf oci://ghcr.io/nginx/charts/nginx-gateway-fabric --version 2.9.1 \
    -n nginx-gateway --create-namespace --set nginxGateway.snippets.enable=true \
    --wait --timeout 300s
