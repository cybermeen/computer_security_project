#!/usr/bin/env bash
# Step 3: merge normal+script with agent into combined dataset files.
# Edit the six names below if yours differ, then run: ./tools/merge.sh
set -euo pipefail

NS_RUNS="runs/runs_normal&script.csv";                     AG_RUNS="runs/runs_agent.csv"
NS_FULL="runs/labeled_events_normal&script.jsonl";         AG_FULL="runs/labeled_events_agent.jsonl"
NS_SAFE="runs/labeled_events_normal&script.safe.jsonl";    AG_SAFE="runs/labeled_events_agent.safe.jsonl"

OUT_RUNS="runs/runs_all.csv"
OUT_FULL="runs/labeled_events_all.jsonl"
OUT_SAFE="runs/labeled_events_all.safe.jsonl"

# headers must match, or the merged CSV is inconsistent
if [[ "$(head -1 "$NS_RUNS" | tr -d '\r')" != "$(head -1 "$AG_RUNS" | tr -d '\r')" ]]; then
  echo "ERROR: $NS_RUNS and $AG_RUNS have different headers. Reconcile the columns first."
  exit 1
fi

cp "$NS_RUNS" "$OUT_RUNS"
tail -n +2 "$AG_RUNS" >> "$OUT_RUNS"
cat "$NS_FULL" "$AG_FULL" > "$OUT_FULL"
cat "$NS_SAFE" "$AG_SAFE" > "$OUT_SAFE"

echo "merged ->"
echo "  $OUT_RUNS   ($(($(wc -l < "$OUT_RUNS") - 1)) runs)"
echo "  $OUT_FULL   ($(wc -l < "$OUT_FULL") events)"
echo "  $OUT_SAFE   ($(wc -l < "$OUT_SAFE") events)"

# optional sanity check: duplicate run_ids across the two sources
dups=$(cut -d, -f1 "$OUT_RUNS" | tail -n +2 | sort | uniq -d | head)
[[ -n "$dups" ]] && echo "WARNING: duplicate run_id(s): $dups"
echo "class balance:"
cut -d, -f4,8 "$OUT_RUNS" | tail -n +2 | sort | uniq -c
