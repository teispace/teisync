#!/usr/bin/env bash
# Runs server/bin/tests/cluster.rs against the release's pods in kind: a device on each pod and one through the
# Service, each seeing every write live. Needs the test built (cargo test --release --test cluster --no-run).
set -euo pipefail
ns=teisync
mapfile -t pods < <(kubectl -n "$ns" get pods -l app.kubernetes.io/instance=teisync,app.kubernetes.io/name=teisync \
  --field-selector=status.phase=Running -o name)
[[ ${#pods[@]} -eq 2 ]] || { echo "expected 2 running pods, got ${#pods[@]}: ${pods[*]}"; exit 1; }
forwards=()
trap 'kill "${forwards[@]}" 2>/dev/null || true' EXIT
port=18081
addrs=()
for target in "${pods[@]}" svc/teisync; do
  kubectl -n "$ns" port-forward "$target" "$port:8080" >/dev/null &
  forwards+=("$!")
  addrs+=("127.0.0.1:$port")
  port=$((port + 1))
done
for a in "${addrs[@]}"; do
  for _ in $(seq 50); do
    curl -fsS "http://$a/readyz" >/dev/null 2>&1 && break
    sleep 0.2
  done
  curl -fsS "http://$a/readyz"
  echo " $a"
done
TEISYNC_CLUSTER_ADDRS="$(IFS=,; echo "${addrs[*]}")" \
  cargo test --release --locked -p teisync-server --test cluster -- --nocapture
