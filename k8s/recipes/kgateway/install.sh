#!/bin/sh
# Install kgateway v2.5.2 with its two Helm charts.
set -eu
sh "$(dirname "$0")/../_shared/gateway-api.sh"
helm upgrade -i kgateway-crds oci://cr.kgateway.dev/kgateway-dev/charts/kgateway-crds \
    --version v2.5.2 -n kgateway-system --create-namespace --wait --timeout 300s
helm upgrade -i kgateway oci://cr.kgateway.dev/kgateway-dev/charts/kgateway \
    --version v2.5.2 -n kgateway-system --wait --timeout 300s
