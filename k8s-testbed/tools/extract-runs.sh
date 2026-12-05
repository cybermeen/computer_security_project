#!/usr/bin/env bash
# Export every run in runs/runs.csv to per-run JSONL files plus a combined,
# labelled file for the detectors. Reads the root-owned audit log via sudo and
# pipes it to the Python extractor (which writes outputs as you, not root).
#
# Usage: ./tools/extract-runs.sh
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sudo cat "$DIR"/audit-logs/audit*.log | python3 -I "$DIR/tools/extract_runs.py"
