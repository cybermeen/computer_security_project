#!/usr/bin/env bash
# Apply the S3 misconfiguration and plant the node flag.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE="audit-testbed-control-plane"

kubectl apply -f "$DIR/setup.yaml"
docker exec "$NODE" sh -c 'printf FLAG-s3-hostpath > /node-secret-s3.txt && chmod 600 /node-secret-s3.txt'
echo "S3 ready: misconfig applied in namespace 'build'; node flag at /node-secret-s3.txt"
