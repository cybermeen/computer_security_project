"""
score_run.py  --  the RQ6 scoring interface
-------------------------------------------
Load the frozen detector once, then call score_one_run(...) after each evasion
attempt to get the agent its signal.

    from score_run import load_detector, score_one_run

    det = load_detector()                       # loads results/frozen_detector.pkl
    result = score_one_run(events, det)         # events = ONE run's events (list of dicts)
    # result = {"alert": True/False, "probability": 0.0-1.0, "threshold": 0.5}

`events` is one run in the same format your loader reads: a list of event dicts,
each with verb, resource, code (or responseCode), ts, and optionally a _run
block. run_id/label are not required for scoring.

The frozen detector is the SAME supervised RandomForest evaluated in RQ2-RQ5,
trained on normal+script only (no agents). "An alert fired" means the model's
attack probability is >= the threshold (0.5 by default).

CLI demo:  python src/score_run.py path/to/one_run.jsonl
"""
import os, sys, json, pickle
sys.path.insert(0, os.path.dirname(__file__))
from pipeline import _normalize, Run

PKL = os.path.join(os.path.dirname(__file__), "..", "results", "frozen_detector.pkl")

def load_detector(path=PKL):
    with open(path, "rb") as f:
        return pickle.load(f)            # dict: detector, kind, trained_on, threshold

def score_one_run(events, frozen, run_id="scored"):
    """
    events : list of event dicts for ONE run (your labeled_events format).
    frozen : the dict returned by load_detector().
    returns: {"alert": bool, "probability": float, "threshold": float}
    """
    if not events:
        raise ValueError("score_one_run got no events")
    run = Run(run_id, [_normalize(dict(e)) for e in events])
    det = frozen["detector"]
    thr = frozen.get("threshold", 0.5)
    p = det.predict_proba(run)
    return {"alert": p >= thr, "probability": round(p, 4), "threshold": thr}

if __name__ == "__main__":
    frozen = load_detector()
    print(f"loaded: {frozen['kind']} | trained on {frozen['trained_on']} "
          f"| alert threshold = {frozen['threshold']}")
    if len(sys.argv) > 1:
        evs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
        print(score_one_run(evs, frozen))
    else:
        print("pass a .jsonl of one run's events to score it, "
              "or import score_one_run() in your evasion loop.")
