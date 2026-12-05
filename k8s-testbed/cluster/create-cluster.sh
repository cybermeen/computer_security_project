#!/usr/bin/env bash
# Create the single-node kind cluster with API-server audit logging.
# Usage:  ./cluster/create-cluster.sh            (from anywhere)
#         KIND_IMAGE=kindest/node:v1.xx.y ./cluster/create-cluster.sh   (pin a version)
set -euo pipefail

TESTBED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER_NAME="audit-testbed"
TEMPLATE="$TESTBED_DIR/cluster/kind-config.template.yaml"
GENERATED="$TESTBED_DIR/cluster/kind-config.generated.yaml"

for bin in docker kind; do
  command -v "$bin" >/dev/null || { echo "ERROR: '$bin' not found on PATH"; exit 1; }
done
docker info >/dev/null 2>&1 || { echo "ERROR: Docker daemon not running"; exit 1; }

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  echo "Cluster '$CLUSTER_NAME' already exists. Delete it first:  kind delete cluster --name $CLUSTER_NAME"
  exit 1
fi

mkdir -p "$TESTBED_DIR/audit-logs"
sed "s|__TESTBED_DIR__|$TESTBED_DIR|g" "$TEMPLATE" > "$GENERATED"

IMAGE_ARGS=()
[[ -n "${KIND_IMAGE:-}" ]] && IMAGE_ARGS=(--image "$KIND_IMAGE")

kind create cluster --config "$GENERATED" "${IMAGE_ARGS[@]}" --wait 120s

echo
echo "Waiting for first audit events..."
for _ in $(seq 1 30); do
  [[ -s "$TESTBED_DIR/audit-logs/audit.log" ]] && break
  sleep 2
done

if [[ -s "$TESTBED_DIR/audit-logs/audit.log" ]]; then
  echo "OK: audit log is being written to $TESTBED_DIR/audit-logs/audit.log"
  echo "    $(sudo wc -l "$TESTBED_DIR/audit-logs/audit.log" | cut -d" " -f1) events so far  (log is root-owned: read it with sudo)"
else
  echo "WARNING: audit.log is empty or missing. Check:"
  echo "  docker exec $CLUSTER_NAME-control-plane ls -l /var/log/kubernetes/audit/"
  exit 1
fi
