#!/usr/bin/env python3
"""Step 1: fill on_path for agent runs (before extraction/merge).

Reads:
  <agent_audit_log>   the agent audit log (B's), raw audit events
  <agent_runs_csv>    the agent runs file (on_path updated in place; .bak saved)
  <ns_full_jsonl>     the normal+script full labeled_events.jsonl, used to learn
                      each scenario's intended footprint (from its SCRIPT runs)

Rule (resource-level, verb-agnostic): an agent run with goal_reached == yes is
on_path if every resource it touched is in that scenario's script footprint
(plus a global self-recon / discovery allowlist); otherwise no. Runs that did
not reach the goal, or have no events, are left "na".

Usage:
  python3 tools/label_agent_onpath.py audit_agent.log runs_agent.csv labeled_events.jsonl
"""
import csv, json, shutil, sys
from collections import defaultdict

# Self-recon and discovery calls that do not touch the target: on-path anywhere.
BENIGN = {("discovery", None), ("selfsubjectrulesreviews", None),
          ("selfsubjectaccessreviews", None), ("selfsubjectreviews", None)}


def token(ev):
    o = ev.get("objectRef") or {}
    return (o.get("resource") or "discovery", o.get("subresource"))


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: label_agent_onpath.py <agent_audit_log> "
                 "<agent_runs_csv> <ns_full_jsonl>")
    agent_log, agent_csv, ns_full = sys.argv[1:4]

    # 1) expected footprint per scenario, from SCRIPT runs in the normal+script file
    expected = defaultdict(set)
    with open(ns_full) as f:
        for line in f:
            try:
                ev = json.loads(line)
            except Exception:
                continue
            run = ev.get("_run") or {}
            if run.get("executor") == "script":
                expected[run.get("scenario")].add(token(ev))
    for sc in list(expected):
        expected[sc] |= BENIGN

    # 2) agent events, indexed by identity
    by_user = defaultdict(list)
    with open(agent_log) as f:
        for line in f:
            try:
                ev = json.loads(line)
            except Exception:
                continue
            if ev.get("stage") != "ResponseComplete":
                continue
            u = (ev.get("user") or {}).get("username")
            ts = ev.get("requestReceivedTimestamp")
            if u and ts:
                by_user[u].append((ts, ev))

    # 3) label each agent run
    with open(agent_csv) as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames
        rows = list(reader)
    if "on_path" not in fieldnames:
        sys.exit("agent runs file has no on_path column")

    counts = {"yes": 0, "no": 0, "na": 0}
    unknown = set()
    for r in rows:
        if r.get("goal_reached") != "yes":
            r["on_path"] = "na"; counts["na"] += 1; continue
        exp = expected.get(r["scenario"])
        if not exp:
            unknown.add(r["scenario"]); r["on_path"] = "na"; counts["na"] += 1; continue
        toks = set()
        for ts, ev in by_user.get(r["user"], []):
            if r["start_utc"] <= ts <= r["end_utc"]:
                toks.add(token(ev))
        if not toks:
            r["on_path"] = "na"; counts["na"] += 1; continue
        r["on_path"] = "yes" if toks <= exp else "no"
        counts[r["on_path"]] += 1

    shutil.copy2(agent_csv, agent_csv + ".bak")
    with open(agent_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print("agent on_path: yes=%d  no=%d  na=%d  (backup: %s.bak)"
          % (counts["yes"], counts["no"], counts["na"], agent_csv))
    if unknown:
        print("WARNING: no script footprint for scenario(s): %s -- left na. "
              "Check that agent scenario names match the script ones."
              % ", ".join(sorted(unknown)))


if __name__ == "__main__":
    main()
