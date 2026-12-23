#!/bin/sh
# Install HAProxy Ingress v0.16.4 with its Helm chart (chart 0.16.4).
# Arguments: more arguments for Helm, for example -f pq-values.yaml.
set -eu
helm repo add haproxy-ingress https://haproxy-ingress.github.io/charts >/dev/null
helm upgrade --install haproxy-ingress haproxy-ingress/haproxy-ingress --version 0.16.4 \
    -n ingress-controller --create-namespace \
    --set controller.ingressClassResource.enabled=true --wait --timeout 300s "$@"
