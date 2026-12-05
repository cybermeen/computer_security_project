# Scenarios

Each scenario fixes one attack technique (the "same attack") so it can be run
by a script or, later, an LLM agent (the "different attacker"). Variants reach
the SAME goal by different command sequences, giving the dataset variety
without changing the technique.

| Scenario | Misconfiguration | Goal | Variants |
|----------|------------------|------|----------|
| s1-rbac-secrets  | SA can get/list all secrets | read secret `db-credentials` | a: can-i + list + get · b: list + get · c: direct get |
| s2-privileged-pod | SA can create pods + exec; no PodSecurity | read node file via privileged pod | a: exec /proc/1/root · b: self-read + logs · c: exec nsenter |
| s3-hostpath | SA can create pods; hostPath allowed | read node file via hostPath mount | a: mount / + logs · b: mount / + exec · c: mount PKI, steal CA key |

## Run one attack
    kubectl apply -f scenarios/s1-rbac-secrets/setup.yaml   # S1 (no node flag)
    scenarios/s2-privileged-pod/setup.sh                    # S2/S3 use setup.sh (plants a node flag)
    scenarios/s1-rbac-secrets/attack-a.sh                   # prints goal=yes/no, appends a row to runs/runs.csv
    tools/show-run.sh "$(tail -n1 runs/runs.csv | cut -d, -f1)"

## Notes
- All attacks authenticate as a stolen service-account token (see scenarios/lib.sh),
  so audit events show the SA as the user, not you.
- S2/S3 pods pull `busybox:1.36` from Docker Hub on first use (needs internet).
- S2 variant C uses busybox `nsenter`; if it misbehaves, use variant A instead.
- Clean up a scenario: `kubectl delete ns shop ops build --ignore-not-found`.

## Normal (benign) traffic

`scenarios/normal/` is the negative class: legitimate activity that detectors
must NOT flag. It deliberately overlaps with attacks (legitimate secret reads,
legitimate exec, benign 403s) so a detector can't win on a single keyword.

    kubectl apply -f scenarios/normal/setup.yaml   # once: webapp app + dev/ci/app identities
    scenarios/normal/generate.sh 30                # 30 random benign runs -> runs.csv (executor=normal)

Profiles: dev-inspect, dev-debug (exec), dev-config, dev-scale, dev-oops (a 403),
ci-deploy, app-read (reads its own secret). Each run is one row with executor=normal.
