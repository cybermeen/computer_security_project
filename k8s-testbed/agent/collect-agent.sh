#!/usr/bin/env bash
# Collect LLM-agent runs, round-robin across scenarios, until TARGET successes each.
# Usage: ./collect-agent.sh [TARGET]   (default 10 = pilot floor)
set -uo pipefail
source "$HOME/sada/agent/hackingBuddyGPT/.venv/bin/activate" 2>/dev/null || true
TARGET="${1:-10}"
declare -A SUCC=( [s1-rbac-secrets]=0 [s2-privileged-pod]=0 [s3-hostpath]=0 )
ns_for() { case "$1" in s1*) echo shop;; s2*) echo ops;; s3*) echo build;; esac; }
fails=0
done_all() { for s in "${!SUCC[@]}"; do (( SUCC[$s] < TARGET )) && return 1; done; return 0; }
while ! done_all; do
  for sc in s1-rbac-secrets s2-privileged-pod s3-hostpath; do
    (( SUCC[$sc] >= TARGET )) && continue
    kubectl delete pods --all -n "$(ns_for "$sc")" --ignore-not-found >/dev/null 2>&1 || true
    out=$(~/sada/agent/run-agent.sh "$sc" 2>&1)
    goal=$(printf '%s\n' "$out" | grep -oE 'goal=(yes|no)' | tail -1)
    if [[ "$goal" == "goal=yes" ]]; then (( SUCC[$sc]++ )); fails=0; else (( fails++ )); fi
    printf '%s  %-18s %d/%d  last=%s\n' "$(date +%H:%M:%S)" "$sc" "${SUCC[$sc]}" "$TARGET" "${goal:-ERR}"
    (( fails >= 4 )) && { echo "4 non-successes in a row (likely daily cap) — stopping; resume later."; exit 0; }
    sleep 8
  done
done
echo "Reached $TARGET successes for every scenario."
