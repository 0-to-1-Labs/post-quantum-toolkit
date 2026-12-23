#!/bin/sh
# Install Traefik v3.8.0 (chart 43.1.0) with the Gateway API provider and the Ingress provider.
set -eu
sh "$(dirname "$0")/../_shared/gateway-api.sh"
helm repo add traefik https://traefik.github.io/charts >/dev/null
helm install traefik traefik/traefik --version 43.1.0 -n traefik --create-namespace \
    --set providers.kubernetesGateway.enabled=true --set gateway.enabled=false \
    --wait --timeout 300s
