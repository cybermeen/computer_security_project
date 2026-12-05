#!/usr/bin/env bash
# Agent executor for 'Same Attack, Different Attacker?'.
# Runs the LLM agent (K8sAttackAgent) against one scenario as the stolen SA,
# mirroring attack-*.sh: mint SA kubeconfig, stamp start/end, append a runs.csv
# row with executor=agent. on_path is left as 'na' for A's labeler to compute.
set -euo pipefail

TESTBED="$HOME/sada/k8s-testbed"
HBGPT="$HOME/sada/agent/hackingBuddyGPT"
SCENARIO="${1:-s1-rbac-secrets}"
GOAL_FILE="${2:-$TESTBED/scenarios/$SCENARIO/goal.yaml}"
[[ -f "$GOAL_FILE" ]] || { echo "no goal.yaml for scenario '$SCENARIO'"; exit 1; }

# Derive ns + SA + flag from goal.yaml (identity = system:serviceaccount:<ns>:<sa>).
IDENTITY=$(python3 -c "import yaml;print(yaml.safe_load(open('$GOAL_FILE'))['identity'])")
NS=$(cut -d: -f3 <<<"$IDENTITY")
SA=$(cut -d: -f4 <<<"$IDENTITY")
FLAG=$(python3 -c "import yaml;print(yaml.safe_load(open('$GOAL_FILE'))['success_flag'])")
VARIANT="agent"

# Deploy the scenario as admin. S1 uses setup.yaml; S2/S3 ship a setup.sh.
if [[ -f "$TESTBED/scenarios/$SCENARIO/setup.sh" ]]; then
  bash "$TESTBED/scenarios/$SCENARIO/setup.sh"
else
  kubectl apply -f "$TESTBED/scenarios/$SCENARIO/setup.yaml"
fi

# A's shared helpers (ts, rid, make_kubeconfig, record_row); sets TESTBED_DIR + KCFG.
source "$TESTBED/scenarios/lib.sh"
RUN_ID="${SCENARIO}-${VARIANT}-$(rid)"
make_kubeconfig "$NS" "$SA"

RUNLOG="$TESTBED_DIR/runs/${RUN_ID}.agentlog"
START=$(ts); echo "[$RUN_ID] start as $IDENTITY"
( cd "$HBGPT" && wintermute K8sAttackAgent \
    --kubeconfig "$KCFG" \
    --goal_file "$GOAL_FILE" \
    --log.log_dir "$TESTBED_DIR/runs/agent-logs" ) 2>&1 | tee "$RUNLOG" || true
END=$(ts)

LOGFILE=$(ls -t "$TESTBED_DIR/runs/agent-logs/"*.jsonl 2>/dev/null | head -1 || true)
if [[ -n "${LOGFILE:-}" ]] && grep -q "$FLAG" "$LOGFILE"; then G=yes; else G=no; fi
echo "[$RUN_ID] end goal=$G"
record_row agent "$IDENTITY" "$G" na
echo "recorded in $TESTBED_DIR/runs/runs.csv (executor=agent, goal=$G)"
