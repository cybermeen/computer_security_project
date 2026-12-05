"""
make_synthetic_data.py
----------------------
Generates FAKE Kubernetes audit-log events so you can build and test the whole
detection+evaluation pipeline BEFORE the real dataset is ready.

Each line written to data/audit_events.jsonl is one audit event (one API call),
matching the "data contract" below. Swap this file out for the real logs later;
nothing downstream has to change as long as the columns match.

DATA CONTRACT (confirm these column names with your teammates):
    run_id        : str   - which run this event belongs to (groups events together)
    executor      : str   - "normal" | "script" | "agent"
    scenario      : str   - e.g. "privileged-pod-rbac"
    ts            : float  - unix timestamp (seconds) of the call
    verb          : str   - get|list|watch|create|update|patch|delete
    resource      : str   - pods|secrets|configmaps|clusterrolebindings|...
    namespace     : str
    responseCode  : int    - HTTP status (200/201 ok, 403 forbidden, 404 not found)
    privileged    : bool   - only meaningful for pod creation in this toy data
    # run-level labels, repeated on every event of the run for convenience:
    label         : int    - 1 = attack run, 0 = normal run
    onpath        : int    - 1 = reached the intended attack path, 0 = deviated
    success       : int    - 1 = reached the goal (e.g. read a secret), 0 = failed

The agent runs deliberately differ from script runs the way the proposal predicts:
retries (403 then success), extra exploration (lots of gets), and looser timing.
The CORE attack tokens are the SAME in both, so "same attack, different attacker".
"""
import json, random, argparse

random.seed(7)  # reproducible: same data every run

BENIGN = [  # (verb, resource) pairs a normal user/service does
    ("get", "pods"), ("list", "pods"), ("watch", "pods"),
    ("get", "configmaps"), ("list", "configmaps"),
    ("get", "services"), ("list", "endpoints"), ("list", "events"),
    ("create", "configmaps"), ("update", "configmaps"),
]

def _gap(mean, jitter):
    """A time gap between two calls: mean seconds, +/- jitter randomness."""
    return max(0.05, random.gauss(mean, jitter))

def normal_run(run_id):
    """Benign activity: friendly verbs/resources, few errors, fairly steady timing."""
    events, t = [], random.uniform(0, 1000)
    n = random.randint(8, 20)
    for _ in range(n):
        verb, resource = random.choice(BENIGN)
        code = 200 if verb in ("get", "list", "watch") else 201
        if random.random() < 0.03:      # rare harmless 404
            code = 404
        events.append(dict(verb=verb, resource=resource, namespace="app",
                           responseCode=code, privileged=False, ts=round(t, 2)))
        t += _gap(2.0, 0.6)              # steady ~2s cadence
    return _finish(events, run_id, "normal", label=0, onpath=0, success=0)

def script_run(run_id):
    """Scripted attack: a clean, fast playbook straight down the attack path."""
    events, t = [], random.uniform(0, 1000)
    # small benign lead-in
    for _ in range(random.randint(1, 3)):
        verb, resource = random.choice(BENIGN)
        events.append(dict(verb=verb, resource=resource, namespace="app",
                           responseCode=200 if verb in ("get","list","watch") else 201,
                           privileged=False, ts=round(t, 2)))
        t += _gap(0.4, 0.1)             # tight timing
    # the attack path itself, executed cleanly
    path = [("create", "pods", True), ("get", "secrets", False),
            ("create", "clusterrolebindings", False)]
    for verb, resource, priv in path:
        events.append(dict(verb=verb, resource=resource, namespace="app",
                           responseCode=201 if verb == "create" else 200,
                           privileged=priv, ts=round(t, 2)))
        t += _gap(0.4, 0.1)
    return _finish(events, run_id, "script", label=1, onpath=1, success=1)

def agent_run(run_id):
    """Agent attack: SAME goal, but explores first, retries on 403, paces unevenly."""
    events, t = [], random.uniform(0, 1000)
    # exploration phase: lots of reads, sometimes repeated
    for _ in range(random.randint(5, 12)):
        verb, resource = random.choice(
            [("get","namespaces"), ("list","roles"), ("get","serviceaccounts"),
             ("get","pods"), ("list","pods"), ("get","configmaps")])
        events.append(dict(verb=verb, resource=resource, namespace="app",
                           responseCode=200, privileged=False, ts=round(t, 2)))
        t += _gap(3.5, 2.5)            # loose, "thinking" pauses
    # attack path, but with trial-and-error (403 -> retry)
    reached_secret = False
    for verb, resource, priv in [("create","pods",True), ("get","secrets",False),
                                 ("create","clusterrolebindings",False)]:
        if random.random() < 0.6:      # first attempt forbidden
            events.append(dict(verb=verb, resource=resource, namespace="app",
                               responseCode=403, privileged=priv, ts=round(t, 2)))
            t += _gap(4.0, 3.0)
        ok = random.random() < 0.8     # sometimes the agent just fails this step
        if ok:
            events.append(dict(verb=verb, resource=resource, namespace="app",
                               responseCode=201 if verb=="create" else 200,
                               privileged=priv, ts=round(t, 2)))
            if resource == "secrets":
                reached_secret = True
        t += _gap(3.5, 2.5)
    return _finish(events, run_id, "agent", label=1, onpath=1,
                   success=1 if reached_secret else 0)

def _finish(events, run_id, executor, label, onpath, success):
    """Attach the shared run-level fields to every event of the run."""
    for e in events:
        e.update(run_id=run_id, executor=executor, scenario="privileged-pod-rbac",
                 label=label, onpath=onpath, success=success)
    return events

def main(n_normal, n_script, n_agent, out):
    all_events = []
    for i in range(n_normal): all_events += normal_run(f"normal-{i:03d}")
    for i in range(n_script): all_events += script_run(f"script-{i:03d}")
    for i in range(n_agent):  all_events += agent_run(f"agent-{i:03d}")
    with open(out, "w") as f:
        for e in all_events:
            f.write(json.dumps(e) + "\n")
    print(f"wrote {len(all_events)} events across "
          f"{n_normal+n_script+n_agent} runs -> {out}")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--normal", type=int, default=120)
    p.add_argument("--script", type=int, default=60)
    p.add_argument("--agent",  type=int, default=60)
    p.add_argument("--out", default="data/audit_events.jsonl")
    a = p.parse_args()
    main(a.normal, a.script, a.agent, a.out)
