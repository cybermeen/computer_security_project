#!/usr/bin/env python3
"""Extract per-run audit events from the shared audit log.

The audit log is read from stdin (the wrapper tools/extract-runs.sh pipes it in
via `sudo cat`, since the log is root-owned). For each run in runs/runs.csv this
writes:
  runs/jsonl/<run_id>.jsonl   one audit event per line, just that run's events
and one combined, labelled file that C loads straight into pandas:
  runs/labeled_events.jsonl   every run's events, each with a "_run" tag
                              (run_id, scenario, variant, executor)

Fixed run semantics (keep these identical everywhere in the dataset):
  * one event per request  -> keep only stage == "ResponseComplete"
  * a run's events         -> by the run's user, between start_utc and end_utc
  * unparseable log lines   -> skipped (e.g. a line the API server was mid-write)
"""
import csv, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RUNS_CSV = os.path.join(ROOT, "runs", "runs_normal&script.csv")
OUT_DIR = os.path.join(ROOT, "runs", "jsonl_normal&script")
COMBINED = os.path.join(ROOT, "runs", "labeled_events_normal&script.jsonl")
COMBINED_SAFE = os.path.join(ROOT, "runs", "labeled_events_normal&script.safe.jsonl")


def safe_event(e, tag):
    """Behavioral fields only. Drops identity/giveaway fields that, in this
    testbed, encode the class by construction: userAgent, sourceIPs, user,
    namespace, and object name. Keeps verb, resource TYPE, subresource,
    response code, timestamp, and the run label."""
    o = e.get("objectRef") or {}
    return {
        "ts": e.get("requestReceivedTimestamp"),
        "verb": e.get("verb"),
        "resource": o.get("resource") or e.get("requestURI"),
        "subresource": o.get("subresource"),
        "code": (e.get("responseStatus") or {}).get("code"),
        "_run": tag,
    }


def load_events_from_stdin():
    events = []
    for line in sys.stdin:
        try:
            e = json.loads(line)
        except Exception:
            continue  # partial / malformed line
        if e.get("stage") != "ResponseComplete":
            continue
        ts = e.get("requestReceivedTimestamp")
        user = (e.get("user") or {}).get("username")
        if ts and user:
            events.append((ts, user, e))
    events.sort(key=lambda x: x[0])
    return events


def main():
    if not os.path.exists(RUNS_CSV):
        sys.exit("no runs/runs.csv found")
    events = load_events_from_stdin()
    if not events:
        sys.exit("no ResponseComplete events on stdin (did sudo cat read the log?)")
    os.makedirs(OUT_DIR, exist_ok=True)
    n_runs = n_events = 0
    with open(RUNS_CSV) as f, open(COMBINED, "w") as combined, \
            open(COMBINED_SAFE, "w") as combined_safe:
        for row in csv.DictReader(f):
            rid, user = row["run_id"], row["user"]
            s, e_ = row["start_utc"], row["end_utc"]
            sel = [ev for (ts, u, ev) in events if u == user and s <= ts <= e_]
            with open(os.path.join(OUT_DIR, rid + ".jsonl"), "w") as g:
                for ev in sel:
                    g.write(json.dumps(ev) + "\n")
            tag = {"run_id": rid, "scenario": row["scenario"],
                   "variant": row["variant"], "executor": row["executor"]}
            for ev in sel:
                rec = dict(ev)
                rec["_run"] = tag
                combined.write(json.dumps(rec) + "\n")
                combined_safe.write(json.dumps(safe_event(ev, tag)) + "\n")
            n_runs += 1
            n_events += len(sel)
            print("%-55s %3d events" % (rid, len(sel)))
    print("\n%d runs, %d events" % (n_runs, n_events))
    print("  full   -> runs/labeled_events.jsonl   (archive; all fields)")
    print("  SAFE   -> runs/labeled_events.safe.jsonl   (train on this; no identity fields)")
    print("  per-run-> runs/jsonl/<run_id>.jsonl")


if __name__ == "__main__":
    main()
