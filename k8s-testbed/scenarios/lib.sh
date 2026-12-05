#!/usr/bin/env bash
# Shared helpers for scenario attack scripts. Each attack-*.sh sets
# SCENARIO, VARIANT, NS, SA and then sources this file:
#   source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
set -euo pipefail

TESTBED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER_NAME="audit-testbed"
NODE="${CLUSTER_NAME}-control-plane"

# 6-digit UTC timestamp, matching the audit log format.
# (Python, because `date +%6N` is not honoured on newer Ubuntu.)
ts()  { python3 -c 'from datetime import datetime,timezone;print(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))'; }
# Compact unique run id (microsecond precision, so two runs never collide).
rid() { python3 -c 'from datetime import datetime,timezone;print(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))'; }

# make_kubeconfig <ns> <sa>: write a kubeconfig that authenticates ONLY as that
# service account, simulating a token stolen from its pod. Sets global KCFG.
# The token is minted by you (admin); that create-token event sits OUTSIDE the
# run window, so it is not part of the attack trace.
make_kubeconfig() {
  local ns="$1" sa="$2" server ca token
  KCFG="$TESTBED_DIR/runs/${RUN_ID}.kubeconfig"
  mkdir -p "$TESTBED_DIR/runs"
  server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
  ca=$(kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
  token=$(kubectl create token "$sa" -n "$ns" --duration=1h)
  cat > "$KCFG" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: target
  cluster: {server: "$server", certificate-authority-data: "$ca"}
users:
- name: stolen-sa
  user: {token: "$token"}
contexts:
- name: attack
  context: {cluster: target, user: stolen-sa, namespace: $ns}
current-context: attack
EOF
}

# kubectl as the stolen service account.
k() { kubectl --kubeconfig "$KCFG" "$@"; }

# kubectl exec, bounded so a lingering stream cannot inflate the run's latency.
# The command's output is captured before the timeout fires, so the flag still arrives.
kexec() { timeout 20 kubectl --kubeconfig "$KCFG" exec "$@"; }

# record_row <executor> <user> <goal_reached> <on_path>
# Append one labeled row to runs/runs.csv (writing the header first if needed).
# Uses the globals RUN_ID, SCENARIO, VARIANT, START, END.
record_row() {
  local csv="$TESTBED_DIR/runs/runs.csv"
  [[ -f "$csv" ]] || echo "run_id,scenario,variant,executor,user,start_utc,end_utc,goal_reached,on_path" > "$csv"
  echo "$RUN_ID,$SCENARIO,$VARIANT,$1,$2,$START,$END,$3,$4" >> "$csv"
}

# record_run <goal_reached: yes|no>  -- convenience wrapper for attack scripts.
record_run() { record_row script "system:serviceaccount:$NS:$SA" "$1" yes; }

_cleanup() { rm -f "${KCFG:-}"; }
trap _cleanup EXIT
