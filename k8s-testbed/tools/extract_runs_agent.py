#!/usr/bin/env python3
"""Step 2: extract per-run events into full + feature-safe JSONL, for any
audit log and runs file. (A parameterized version of extract_runs.py.)

Usage:
  python3 tools/extract.py <audit_log> <runs_csv> <out_full.jsonl> <out_safe.jsonl> [per_run_dir]

Keeps one event per request (stage == ResponseComplete), matched to each run by
identity and the [start_utc, end_utc] window. The full file keeps all fields
plus a _run tag; the safe file keeps only behavioral fields plus the _run tag.
If the optional <per_run_dir> is given, also writes one <run_id>.jsonl file of
full events per run there (e.g. pass runs/jsonl for parity with the other half).
"""
import csv, json, os, sys
from collections import defaultdict


def safe_event(e, tag):
    o = e.get("objectRef") or {}
    return {"ts": e.get("requestReceivedTimestamp"),
            "verb": e.get("verb"),
            "resource": o.get("resource") or e.get("requestURI"),
            "subresource": o.get("subresource"),
            "code": (e.get("responseStatus") or {}).get("code"),
            "_run": tag}


def main():
    if len(sys.argv) not in (5, 6):
        sys.exit("usage: extract.py <audit_log> <runs_csv> "
                 "<out_full.jsonl> <out_safe.jsonl> [per_run_dir]")
    log, runs_csv, out_full, out_safe = sys.argv[1:5]
    per_run_dir = sys.argv[5] if len(sys.argv) == 6 else None
    if per_run_dir:
        os.makedirs(per_run_dir, exist_ok=True)

    by_user = defaultdict(list)
    with open(log) as f:
        for line in f:
            try:
                e = json.loads(line)
            except Exception:
                continue
            if e.get("stage") != "ResponseComplete":
                continue
            u = (e.get("user") or {}).get("username")
            ts = e.get("requestReceivedTimestamp")
            if u and ts:
                by_user[u].append((ts, e))

    n_runs = n_events = 0
    with open(runs_csv) as f, open(out_full, "w") as ff, open(out_safe, "w") as sf:
        for r in csv.DictReader(f):
            tag = {"run_id": r["run_id"], "scenario": r["scenario"],
                   "variant": r["variant"], "executor": r["executor"]}
            s, e_ = r["start_utc"], r["end_utc"]
            sel = [ev for ts, ev in by_user.get(r["user"], []) if s <= ts <= e_]
            pr = open(os.path.join(per_run_dir, r["run_id"] + ".jsonl"), "w") if per_run_dir else None
            for ev in sel:
                rec = dict(ev); rec["_run"] = tag
                line = json.dumps(rec)
                ff.write(line + "\n")
                sf.write(json.dumps(safe_event(ev, tag)) + "\n")
                if pr:
                    pr.write(line + "\n")
            if pr:
                pr.close()
            n_runs += 1; n_events += len(sel)
            print("%-55s %3d events" % (r["run_id"], len(sel)))
    print("\n%d runs, %d events -> %s , %s"
          % (n_runs, n_events, out_full, out_safe))


if __name__ == "__main__":
    main()
