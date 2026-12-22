#!/usr/bin/env bash
# Renders deploy/kubernetes/teisync.yaml from the Helm chart with deploy/kubernetes/values.yaml. CI renders it again
# and fails when the committed file differs: change the chart or the values, then run this.
set -euo pipefail
cd "$(dirname "$0")/../.."
{
  cat <<'HEAD'
# teisync-server for clusters without Helm, rendered from deploy/helm/teisync by deploy/kubernetes/render.sh with
# deploy/kubernetes/values.yaml. Don't edit it here: copy it, or patch it with kustomize (kustomization.yaml).
#   kubectl create namespace teisync
#   kubectl -n teisync create secret generic teisync --from-env-file=teisync.env
#   # edit the ConfigMap's teisync.toml (tenants, [files]) in your copy
#   kubectl -n teisync apply -f teisync.yaml
# docs/kubernetes.md walks through it.
HEAD
  helm template teisync deploy/helm/teisync --namespace teisync --skip-tests -f deploy/kubernetes/values.yaml
} > deploy/kubernetes/teisync.yaml
