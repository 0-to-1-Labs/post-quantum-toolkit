#!/bin/sh
# Install Cilium v1.20.5 as the cluster network, with its Gateway API support.
# The cluster must have no other network plugin and no kube-proxy.
# PQTK_API_HOST: the host name of the API server, as the nodes reach it.
set -eu
: "${PQTK_API_HOST:?Set PQTK_API_HOST to the host name of the API server.}"
# Cilium needs the Gateway API CRDs before its start; v1.20.5 wants the experimental
# channel also (TLSRoute). The manifest is pinned by SHA-256 (2026-12-06).
url=https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
curl -fsSL -o /tmp/gateway-api-x.yaml "$url"
echo "e6d2d3407717f54b579b22ad4d164b6863895b3524f21250b0da0c1ff9a05d53  /tmp/gateway-api-x.yaml" | sha256sum -c - >/dev/null
kubectl apply --server-side -f /tmp/gateway-api-x.yaml >/dev/null
helm repo add cilium https://helm.cilium.io >/dev/null
helm install cilium cilium/cilium --version 1.20.5 -n kube-system \
    --set kubeProxyReplacement=true --set k8sServiceHost="$PQTK_API_HOST" --set k8sServicePort=6443 \
    --set gatewayAPI.enabled=true --set ipam.mode=kubernetes --set operator.replicas=1
kubectl -n kube-system rollout status ds/cilium --timeout=600s
kubectl wait --for=condition=Ready node --all --timeout=300s
