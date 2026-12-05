"""
run_real.py
-----------
Runs the three detectors on Shiza's REAL dataset (normal + scripted attacks).

IMPORTANT: this dataset has NO agent runs yet, so we can answer RQ2 (how well
each detector catches scripted attacks, per scenario) and measure the
false-alarm rate on normal traffic -- but NOT the script->agent transfer test
(RQ3). That waits for the agent runs.

Usage:
    python src/run_real.py path/to/labeled_events.jsonl
"""
import os, sys, random
sys.path.insert(0, os.path.dirname(__file__))

from pipeline import load_events, group_runs
from detectors import RuleBased, NGramSequence, Supervised
from evaluate import evaluate_by_scenario

# Rules tuned to THIS testbed, drawn from the attack signatures in the data.
# Deliberately NOT including 'get:secrets' -- normal users read secrets here,
# so that rule would cause false alarms. The cost: the quiet secret-reading
# scenario gets missed. That trade-off is a finding, not a bug.
REAL_RULES = {"create:pods", "create:selfsubjectrulesreviews", "get:namespaces",
              "create:clusterrolebindings", "create:rolebindings"}

def pct(x):
    return "  n/a" if x != x else f"{100*x:5.1f}%"

def split(runs, train_frac=0.6, seed=1):
    rng = random.Random(seed)
    normals = [r for r in runs if r.executor == "normal"]
    scripts = [r for r in runs if r.executor == "script"]
    rng.shuffle(normals); rng.shuffle(scripts)
    cn, cs = int(len(normals)*train_frac), int(len(scripts)*train_frac)
    train = normals[:cn] + scripts[:cs]
    test  = normals[cn:] + scripts[cs:]
    rng.shuffle(train); rng.shuffle(test)
    return train, test

def main(path):
    runs = list(group_runs(load_events(path)).values())
    n_norm = sum(r.executor == "normal" for r in runs)
    n_scr  = sum(r.executor == "script" for r in runs)
    n_agent= sum(r.executor == "agent" for r in runs)
    print(f"\nLoaded {len(runs)} runs: {n_norm} normal, {n_scr} script, {n_agent} agent")
    if n_agent == 0:
        print("No agent runs yet -> reporting RQ2 (per-scenario catch rate) + FPR only.")
        print("The script->agent transfer test (RQ3) runs once agent data arrives.\n")

    train, test = split(runs)
    detectors = {
        "Rule-based":      RuleBased(suspicious=REAL_RULES),
        "N-gram sequence": NGramSequence(k=3.0),
        "Supervised (RF)": Supervised("rf"),
    }

    # discover scenario names for the header
    scens = sorted({r.scenario for r in test if r.label == 1})
    head = f"{'Detector':<18}" + "".join(f"{s[:16]:>18}" for s in scens) + f"{'FPR':>9}"
    print(head); print("-"*len(head))
    for name, det in detectors.items():
        det.fit(train)
        r = evaluate_by_scenario(det, test)
        row = f"{name:<18}"
        for s in scens:
            tpr, n = r[f"TPR::{s}"]
            row += f"{pct(tpr)+f' (n={n})':>18}"
        row += f"{pct(r['FPR_overall']):>9}"
        print(row)

    print("\nEach cell = catch rate (TPR) for that scenario. FPR = false alarms on normal.")
    print("A scenario where every detector scores low is one that looks like normal traffic.")

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "../realdata/bd2f2db9-labeled_events.safe.jsonl"
    main(path)
