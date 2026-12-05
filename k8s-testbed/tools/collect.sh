#!/usr/bin/env bash
# Collect a normal+script dataset at volume: interleaves benign and scripted
# runs (so timing isn't correlated with class), garbage-collects finished pods,
# and extracts a fresh labelled dataset at the end.
#
# Usage:
#   ./tools/collect.sh                                  # 30/variant + 300 normal
#   ./tools/collect.sh --attacks-per-variant 50 --normal 500
#   ./tools/collect.sh --no-extract                     # collect only, extract later
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR"

APV=30; NORMAL=300; EXTRACT=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --attacks-per-variant) APV="$2"; shift 2 ;;
    --normal) NORMAL="$2"; shift 2 ;;
    --no-extract) EXTRACT=0; shift ;;
    *) echo "unknown arg: $1"; exit 1 ;;
  esac
done

echo "Applying scenario setups (idempotent)..."
kubectl apply -f scenarios/s1-rbac-secrets/setup.yaml >/dev/null
scenarios/s2-privileged-pod/setup.sh >/dev/null
scenarios/s3-hostpath/setup.sh >/dev/null
kubectl apply -f scenarios/normal/setup.yaml >/dev/null
kubectl -n webapp rollout status deploy/web --timeout=120s >/dev/null 2>&1 || true

# Build the job list, then shuffle so attacks and normal are interleaved.
JOBS=()
for _ in $(seq "$NORMAL"); do JOBS+=("normal"); done
for s in s1-rbac-secrets s2-privileged-pod s3-hostpath; do
  for v in a b c; do
    for _ in $(seq "$APV"); do JOBS+=("$s:$v"); done
  done
done
mapfile -t JOBS < <(printf '%s\n' "${JOBS[@]}" | shuf)

total=${#JOBS[@]}
echo "Running $total runs ($NORMAL normal + $((APV*9)) attack), interleaved..."
i=0
for job in "${JOBS[@]}"; do
  i=$((i+1))
  if [[ "$job" == normal ]]; then
    scenarios/normal/generate.sh 1 >/dev/null 2>&1 || true
  else
    "scenarios/${job%%:*}/attack-${job##*:}.sh" >/dev/null 2>&1 || true
  fi
  if (( i % 25 == 0 )); then
    echo "  $i / $total"
    for ns in ops build webapp; do
      kubectl -n "$ns" delete pod --field-selector=status.phase=Succeeded --wait=false >/dev/null 2>&1 || true
    done
  fi
done
echo "Done: $total runs recorded in runs/runs.csv"

if [[ "$EXTRACT" == 1 ]]; then
  echo "Extracting dataset..."
  ./tools/extract-runs.sh
fi
