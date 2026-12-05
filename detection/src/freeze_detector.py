"""
freeze_detector.py
------------------
Produces the FROZEN detector for the RQ6 evasion pilot.

It trains the supervised classifier on exactly the same normal+script split used
for RQ2-RQ5 (same seed, same 60/40 split), then pickles the whole thing (scaler +
model) to results/frozen_detector.pkl. Agents were NOT in its training, so the
evasion pilot is measured against the same baseline you reported.

You normally DON'T need to run this -- results/frozen_detector.pkl is already in
the folder. Re-run only if the dataset changes:
    python src/freeze_detector.py data/labeled_events_all.jsonl
"""
import os, sys, random, pickle
sys.path.insert(0, os.path.dirname(__file__))
from pipeline import load_events, group_runs
from detectors import Supervised

OUT = os.path.join(os.path.dirname(__file__), "..", "results", "frozen_detector.pkl")

def build(path):
    runs = list(group_runs(load_events(path)).values())
    normals = [r for r in runs if r.executor == "normal"]
    scripts = [r for r in runs if r.executor == "script"]
    rng = random.Random(1)                       # SAME seed as run_full.py
    rng.shuffle(normals); rng.shuffle(scripts)
    nn, ns = int(len(normals)*.6), int(len(scripts)*.6)
    train = normals[:nn] + scripts[:ns]          # normal+script ONLY, no agents
    det = Supervised("rf").fit(train)
    return det, train

def main(path):
    det, train = build(path)
    with open(OUT, "wb") as f:
        pickle.dump({"detector": det, "kind": "Supervised (RandomForest)",
                     "trained_on": "normal+script (60% split, seed=1), no agents",
                     "threshold": 0.5}, f)
    print(f"froze {len(train)}-run supervised RF -> {OUT}")

    # self-check: a script-ish run should alert, a plain read should not
    from pipeline import Run, _normalize
    mk = lambda rid, evs: Run(rid, [_normalize(dict(e)) for e in evs])
    attack = mk("chk-a", [{"verb":"create","resource":"pods","code":201,"ts":1.0},
                          {"verb":"get","resource":"namespaces","code":403,"ts":2.0},
                          {"verb":"get","resource":"secrets","code":200,"ts":3.0}])
    benign = mk("chk-b", [{"verb":"get","resource":"pods","code":200,"ts":1.0},
                          {"verb":"list","resource":"deployments","code":200,"ts":3.0},
                          {"verb":"get","resource":"configmaps","code":200,"ts":5.0}])
    print(f"self-check  attack p={det.predict_proba(attack):.2f}  "
          f"benign p={det.predict_proba(benign):.2f}  (alert = p >= 0.5)")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/labeled_events_all.jsonl")
