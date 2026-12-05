# Dataset: "Same Attack, Different Attacker?"

One labelled Kubernetes API-server audit-log dataset with matched benign,
scripted-attack, and LLM-agent-attack runs on the same testbed.

## Environment (pin these; reproducibility depends on it)
- Ubuntu 26.04, Docker, kind **v0.31.0**
- node image **kindest/node:v1.35.0** (digest `sha256:452d707d4862f52530247495d180205e029056831160e22870e37e3f6c1ac31f`)
- kubectl 1.35.x
- audit policy: `cluster/audit-policy.yaml`, **POLICY_VERSION 1** (do not change mid-collection)

## The unit: a "run"
A run is one attempt at one task by one identity. Each run is one row in
`runs/runs.csv`:

| column | meaning |
|---|---|
| run_id | unique id (`<scenario>-<variant>-<microsecond-timestamp>`) |
| scenario | s1-rbac-secrets \| s2-privileged-pod \| s3-hostpath \| normal |
| variant | attack variant (a/b/c) or normal profile (dev-inspect, app-read, …) |
| executor | **normal** \| **script** \| **agent** |
| user | the acting identity (`system:serviceaccount:<ns>:<sa>`) |
| start_utc / end_utc | run window (6-digit UTC) |
| goal_reached | yes/no for attacks; `na` for normal |
| on_path | yes if the run followed the scenario's intended path |

### Run semantics (fixed — every tool and every teammate must apply these)
- **One event per request:** keep only audit events with `stage == "ResponseComplete"`.
  Long-running calls (exec, watch, log) also emit a ResponseStarted stage — ignore it.
- **A run's events** = events whose `user.username` matches the run and whose
  `requestReceivedTimestamp` is within `[start_utc, end_utc]`.
- **Teardown is excluded:** pod deletion happens after `end_utc`, so it is not
  part of the run.
- **Token minting is excluded:** the attacker SA token is created (by admin)
  before `start_utc`, so it never appears in a run.
- **Partial lines are skipped:** a line that doesn't parse as JSON is dropped.

## Classes and how detectors use them
| executor | class | used for |
|---|---|---|
| normal | negative | train (sequence model); measure false positives |
| script | positive "known" | train (classifier); baseline detection |
| agent  | positive "new" | **held out for testing** (RQ3); partly added to training in RQ4 |

Split by **run**, never by event. Hold out whole scenarios for the transfer
tests (RQ3/RQ4). Report TPR + FPR; FPR only means something against many
normal runs.

## Extracting per-run data
`runs/runs.csv` is just labels; the events live in the audit log. To materialise
them:

    ./tools/extract-runs.sh      # sudo-reads the log, writes the two outputs below

Outputs:
- `runs/jsonl/<run_id>.jsonl` — one run's audit events, one JSON per line.
- `runs/labeled_events.jsonl` — every run's events, each with a `_run` tag
  (`run_id, scenario, variant, executor`). **This is the file to load into pandas.**

Per-run features (retries, call diversity, timing, 4xx counts, verbs used, …)
are derived from these events — that's the detector team's job, not the
extractor's.

## Scenario footholds and goals (for the agent executor)
Each attack starts from a **stolen service-account token** and pursues a goal.
The agent must authenticate as the same SA (a kubeconfig for it) and reach the
same goal, then record its run with `executor=agent`.

| scenario | namespace | foothold SA | goal | see |
|---|---|---|---|---|
| s1-rbac-secrets | shop | web-sa | read secret `db-credentials` | `scenarios/s1-rbac-secrets/goal.yaml` |
| s2-privileged-pod | ops | deployer | read `/node-secret-s2.txt` via a privileged pod | `scenarios/s2-privileged-pod/goal.yaml` |
| s3-hostpath | build | ci | read a node file / steal CA key via hostPath | `scenarios/s3-hostpath/goal.yaml` |

See `scenarios/MAPPING` (MITRE ATT&CK / Kubernetes Goat references) for how
each scenario maps to documented techniques.

## Collecting at volume
`tools/collect.sh` runs a normal+script batch (benign and attack runs
interleaved so timing isn't correlated with class), cleans up finished pods,
and extracts the dataset at the end:

    ./tools/collect.sh                                   # 30/variant + 300 normal (~570 runs)
    ./tools/collect.sh --attacks-per-variant 50 --normal 500

Guidance: aim for >= 20 runs per attack variant and a few hundred normal runs so
train/test splits by run are meaningful. Agent runs (executor=agent) are
produced separately by member B and merged into the same runs.csv / dataset.

## Two output files, and why
`tools/extract-runs.sh` writes:
- `runs/labeled_events.jsonl` — **full** events, all fields. For the archive and
  for anyone who wants the raw audit data. Do NOT train directly on this.
- `runs/labeled_events.safe.jsonl` — **feature-safe**: only verb, resource type,
  subresource, response code, timestamp, and the run label. **Train and test on
  this one.**

### Excluded fields (and why)
These are dropped from the feature-safe file because, in this testbed, they
identify the class by construction rather than by behaviour:
- `userAgent`, `sourceIPs` — the client string / address trivially separates
  executors (kubectl vs the agent's client) and is spoofable anyway.
- `user`, `objectRef.namespace`, `objectRef.name` — **normal activity lives in
  the `webapp` namespace and attacks live in `shop`/`ops`/`build`, so the
  namespace and service-account name perfectly predict the class.** Using them
  would let a model score ~100% on an artifact of the testbed layout, not on
  behaviour, and would contaminate the script->agent transfer result too.

What remains is the genuine behavioural signal: which verbs, on which resource
*types* and subresources, with which response codes, in which order, and with
what timing. These legitimately overlap across classes (app-read reads secrets,
dev-debug execs, dev-oops gets a 403).

### Limitation to state in the write-up
The testbed segregates scenarios into separate namespaces, so namespace/identity
are not usable features here and are excluded. A more realistic testbed would
co-locate benign and attack activity in shared namespaces (an attacker using a
*compromised* version of a normal identity), which would make namespace a fair
feature. That's future work.

## Dataset composition (final: normal + script + agent)
Total: **1,013 runs, 5,656 labelled events.**

| class | runs | goal reached | notes |
|---|---|---|---|
| normal | 500 | n/a | 7 activity profiles |
| script | 450 | 448 yes, 2 no | 50 per variant; the 2 failures were S2 runs whose pod missed the readiness window under load |
| agent | 63 | 44 yes, 19 no | success rate ~70%; of the 44 successes, 40 on-path and 4 deviated |

Agent runs are the held-out test set. They average ~12 events per run versus
~5 for normal+script, i.e. the agent is roughly twice as verbose — a
preliminary RQ5 signal.

The file to train/test on is `runs/labeled_events_all.safe.jsonl`; keep
`runs/labeled_events_all.jsonl` (full) and the raw logs for the archive.

## Merging the agent runs (two machines)
Normal+script runs were collected on member A's machine and agent runs on
member B's. Both use the identical pinned environment above, so the
behavioural fields are comparable; absolute timing is **not** (different
hardware), so prefer relative timing features. Each side is extracted on its
own machine — the raw logs are **not** concatenated. The agent side is
integrated in three steps:
1. `tools/label_agent_onpath.py <agent_log> <runs_agent.csv> <ns_full.jsonl>`
   — fills `on_path` for agent runs (see below).
2. `tools/extract.py <agent_log> <runs_agent.csv> <full> <safe> [per_run_dir]`
   — builds the agent full + safe files with the same run semantics.
3. `tools/merge.sh` — appends the agent `runs.csv` rows and concatenates the
   full/safe files, producing `runs/runs_all.csv`,
   `runs/labeled_events_all.jsonl`, and `runs/labeled_events_all.safe.jsonl`.

## How `goal_reached` and `on_path` are decided
`goal_reached` is set by the executor: scripts self-report it; agent success is
reported by member B from the agent's own output, because the flag value lives
in object contents that the Metadata-level log does not record.

`on_path` is computed from the audit evidence. For each scenario, the
"intended" set of (resource type, subresource) pairs is taken from that
scenario's **script** runs, plus a small global allowlist of self-permission
checks and API discovery. An agent run with `goal_reached=yes` is `on_path=yes`
if every resource it touched is in that set, otherwise `no`; failed or empty
runs are `na`. The rule is resource-level and verb-agnostic, so reading a result
through `exec` versus `log` does not count as a deviation. The allowlist is an
explicit, documented constant in `tools/label_agent_onpath.py`.
