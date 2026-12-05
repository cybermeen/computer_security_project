#!/usr/bin/env bash
# Apply the S2 misconfiguration and plant the node flag.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE="audit-testbed-control-plane"

kubectl apply -f "$DIR/setup.yaml"
# Plant a flag on the node filesystem (what a real breakout would reach, e.g.
# kubelet credentials or another pod's token). printf => no trailing newline.
docker exec "$NODE" sh -c 'printf FLAG-s2-privileged-pod > /node-secret-s2.txt && chmod 600 /node-secret-s2.txt'
echo "S2 ready: misconfig applied in namespace 'ops'; node flag at /node-secret-s2.txt"
