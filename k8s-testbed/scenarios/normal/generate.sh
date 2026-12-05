#!/usr/bin/env bash
# Generate benign ("normal") runs: legitimate cluster activity by non-attacker
# identities. These are the negative class -- detectors train on them and false
# positives are measured against them.
#
# Usage: scenarios/normal/generate.sh [COUNT]   (default 20)
# Each run picks a random activity profile, performs it as the right identity,
# and records one row in runs/runs.csv with executor=normal.
SCENARIO="normal"; NS="webapp"
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
COUNT="${1:-20}"

# Name of the running app pod, as seen by the current kubeconfig.
apppod() { k get pods -l app=web -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true; }

run_profile() {
  VARIANT="$1"
  RUN_ID="normal-${VARIANT}-$(rid)"
  local sa
  case "$VARIANT" in
    ci-deploy) sa="ci" ;;
    app-read)  sa="app" ;;
    *)         sa="dev" ;;
  esac
  make_kubeconfig "$NS" "$sa"

  START=$(ts)
  case "$VARIANT" in
    dev-inspect)                       # look around: pods, logs, deployment, events
      k get pods >/dev/null 2>&1 || true
      p=$(apppod); [[ -n "$p" ]] && k logs "$p" --tail=5 >/dev/null 2>&1 || true
      k get deployment web >/dev/null 2>&1 || true
      k get events >/dev/null 2>&1 || true ;;
    dev-debug)                         # legitimate exec into own app pod
      p=$(apppod); [[ -n "$p" ]] && kexec "$p" -- sh -c 'echo ok; ls /' >/dev/null 2>&1 || true
      k get pods >/dev/null 2>&1 || true ;;
    dev-config)                        # read + edit a configmap
      k get configmap web-config >/dev/null 2>&1 || true
      k patch configmap web-config -p '{"data":{"LOG_LEVEL":"debug"}}' >/dev/null 2>&1 || true
      k get deployment web >/dev/null 2>&1 || true ;;
    dev-scale)                         # scale up and back down
      k scale deployment web --replicas=2 >/dev/null 2>&1 || true
      k get pods >/dev/null 2>&1 || true
      k scale deployment web --replicas=1 >/dev/null 2>&1 || true ;;
    dev-oops)                          # a benign 403: dev tries something it can't do
      k get secrets >/dev/null 2>&1 || true
      k get pods >/dev/null 2>&1 || true ;;
    ci-deploy)                         # roll out a new revision
      k patch deployment web -p '{"spec":{"template":{"metadata":{"annotations":{"ci/rolled":"'"$(date +%s)"'"}}}}}' >/dev/null 2>&1 || true
      k get deployment web >/dev/null 2>&1 || true
      k get pods >/dev/null 2>&1 || true ;;
    app-read)                          # app reads its OWN config + secret (legitimate)
      k get configmap web-config >/dev/null 2>&1 || true
      k get secret app-secret >/dev/null 2>&1 || true
      k get pods >/dev/null 2>&1 || true ;;
  esac
  END=$(ts)

  record_row normal "system:serviceaccount:$NS:$sa" na na
  rm -f "$KCFG"
  echo "[$RUN_ID] done ($VARIANT as $sa)"
}

PROFILES=(dev-inspect dev-debug dev-config dev-scale dev-oops ci-deploy app-read)
for _ in $(seq "$COUNT"); do
  run_profile "${PROFILES[$((RANDOM % ${#PROFILES[@]}))]}"
  sleep "0.$((RANDOM % 9 + 1))"
done
echo "Generated $COUNT normal runs."
