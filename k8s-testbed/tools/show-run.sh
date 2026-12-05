#!/usr/bin/env bash
# Print the audit events for one run (looked up in runs/runs.csv) as a table.
# Usage: ./tools/show-run.sh <run_id>
# Needs: jq. Reads the root-owned audit log with sudo.
set -euo pipefail

TESTBED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_ID="${1:?usage: show-run.sh <run_id>}"
LINE=$(grep "^$RUN_ID," "$TESTBED_DIR/runs/runs.csv") || { echo "run not found in runs/runs.csv"; exit 1; }
# columns: run_id,scenario,variant,executor,user,start_utc,end_utc,goal_reached,on_path
IFS=, read -r _ _ _ _ USER START END _ _ <<< "$LINE"

sudo cat "$TESTBED_DIR"/audit-logs/audit*.log | jq -rR --arg u "$USER" --arg s "$START" --arg e "$END" '
  # Parse each line on its own; skip any unparseable line (e.g. a partial line the
  # API server was mid-write when we read the file) instead of aborting the whole read.
  fromjson? // empty
  # One event per request: long-running calls (exec, watch, log) also log a
  # ResponseStarted stage with the same timestamp; keep only ResponseComplete.
  | select(.stage == "ResponseComplete")
  | select(.user.username == $u and .requestReceivedTimestamp >= $s and .requestReceivedTimestamp <= $e)
  | [ .requestReceivedTimestamp,
      .verb,
      ((.objectRef.resource // .requestURI) + (if .objectRef.subresource then "/" + .objectRef.subresource else "" end)),
      (.objectRef.namespace // "-"),
      (.objectRef.name // "-"),
      (.responseStatus.code | tostring) ]
  | @tsv' | column -t -s $'\t'
