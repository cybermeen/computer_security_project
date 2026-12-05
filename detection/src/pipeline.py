"""
pipeline.py
-----------
Turns raw audit events into things a detector can use:
  1. load_events  : read the .jsonl file into a list of dicts
  2. group_runs   : bundle events that share a run_id into one Run
  3. features     : compute per-run numbers + the token sequence

A "token" is just the pair verb:resource glued together, e.g. "get:secrets".
A run becomes a sentence of tokens; its behaviour becomes a row of numbers.
"""
import json
from collections import Counter

ERROR_CODES = {400, 401, 403, 404, 409, 422, 429, 500}

class Run:
    """One attack/normal run: its events (time-sorted) plus its labels."""
    def __init__(self, run_id, events):
        self.run_id = run_id
        self.events = sorted(events, key=lambda e: e["ts"])
        first = self.events[0]
        # .get with defaults so a Run can be built for SCORING from bare events
        # (e.g. RQ6 feeds one run with no label) as well as from labelled data.
        self.executor = first.get("executor", "unknown")
        self.scenario = first.get("scenario", "unknown")
        self.label    = int(first.get("label", 0))   # 1 attack, 0 normal (ground truth)
        self.onpath   = int(first.get("onpath", 0))
        self.success  = int(first.get("success", 0))

    @property
    def tokens(self):
        return [f'{e["verb"]}:{e["resource"]}' for e in self.events]


def _iso_to_epoch(ts):
    """'2026-12-04T05:34:14.614197Z' -> float seconds. Pass through if already a number."""
    if isinstance(ts, (int, float)):
        return float(ts)
    from datetime import datetime
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()

def _normalize(raw):
    """
    Map ONE raw event onto the internal column names the pipeline expects.
    Handles two shapes automatically:
      - synthetic: already flat (run_id, executor, responseCode, label, ...)
      - real (Shiza's export): run fields nested under "_run", code instead of
        responseCode, ISO-string ts, resource sometimes a raw URL path, and
        NO explicit label (we derive it: anything not 'normal' is an attack).
    """
    if "_run" in raw:                                   # real export
        run = raw["_run"]
        executor = run["executor"]
        return {
            "run_id":       run["run_id"],
            "executor":     executor,
            "scenario":     run.get("scenario", "unknown"),
            "ts":           _iso_to_epoch(raw["ts"]),
            "verb":         raw["verb"],
            "resource":     raw["resource"],
            "namespace":    raw.get("namespace", ""),
            "responseCode": raw.get("code", raw.get("responseCode", 200)),
            "privileged":   bool(raw.get("privileged", False)),
            "label":        0 if executor == "normal" else 1,
            "onpath":       raw.get("onpath", 0),
            "success":      raw.get("success", 0),
        }
    raw.setdefault("ts", 0.0)                           # synthetic: already flat
    raw["ts"] = _iso_to_epoch(raw["ts"])
    return raw

def load_events(path):
    with open(path) as f:
        return [_normalize(json.loads(line)) for line in f if line.strip()]


def group_runs(events):
    """Return {run_id: Run}. Grouping by run_id is the ONLY assumption about order."""
    buckets = {}
    for e in events:
        buckets.setdefault(e["run_id"], []).append(e)
    return {rid: Run(rid, evs) for rid, evs in buckets.items()}


def features(run):
    """
    Per-run BEHAVIOURAL features (deliberately NOT the attack tokens themselves,
    so the supervised detector learns *how the attacker behaves*, not *what they
    touched* -- this is what lets us measure the script->agent transfer gap).
    """
    evs = run.events
    verbs      = [e["verb"] for e in evs]
    codes      = [e.get("responseCode", e.get("code", 200)) for e in evs]
    ts         = [e["ts"] for e in evs]
    gaps       = [t2 - t1 for t1, t2 in zip(ts, ts[1:])] or [0.0]
    n          = len(evs)
    n_errors   = sum(1 for c in codes if c in ERROR_CODES)
    import statistics as st
    return {
        "n_calls":           n,
        "n_distinct_verbs":  len(set(verbs)),
        "n_distinct_res":    len(set(e["resource"] for e in evs)),
        "n_errors":          n_errors,
        "error_rate":        n_errors / n,
        "frac_get":          sum(v in ("get","list","watch") for v in verbs) / n,
        "n_create":          sum(v == "create" for v in verbs),
        "duration":          ts[-1] - ts[0],
        "mean_gap":          sum(gaps) / len(gaps),
        "std_gap":           st.pstdev(gaps) if len(gaps) > 1 else 0.0,
        "max_gap":           max(gaps),
    }

# The fixed feature order used to build model input rows.
FEATURE_NAMES = ["n_calls", "n_distinct_verbs", "n_distinct_res", "n_errors",
                 "error_rate", "frac_get", "n_create", "duration",
                 "mean_gap", "std_gap", "max_gap"]

def feature_row(run):
    f = features(run)
    return [f[name] for name in FEATURE_NAMES]
