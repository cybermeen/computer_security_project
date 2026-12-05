"""
run_demo.py
-----------
Ties everything together end to end:
  generate data -> group into runs -> split train/test -> fit detectors ->
  evaluate per executor -> print a results table.

The split is the important part for the study's main question (RQ3, transfer):
  TRAIN on normal + script only.  ALL agent runs are held out for TEST.
So any detector that needed to *see* agents to catch them will look weak here --
which is exactly the effect we want to measure, not hide.
"""
import os, sys, random
sys.path.insert(0, os.path.dirname(__file__))

import make_synthetic_data as gen
from pipeline import load_events, group_runs
from detectors import RuleBased, NGramSequence, Supervised
from evaluate import evaluate_by_executor

DATA = os.path.join(os.path.dirname(__file__), "..", "data", "audit_events.jsonl")

def split(runs, train_frac=0.5, seed=1):
    """Train = half the normals + half the scripts. Test = the rest + ALL agents."""
    rng = random.Random(seed)
    normals = [r for r in runs if r.executor == "normal"]
    scripts = [r for r in runs if r.executor == "script"]
    agents  = [r for r in runs if r.executor == "agent"]
    rng.shuffle(normals); rng.shuffle(scripts)
    cut_n, cut_s = int(len(normals)*train_frac), int(len(scripts)*train_frac)
    train = normals[:cut_n] + scripts[:cut_s]
    test  = normals[cut_n:] + scripts[cut_s:] + agents
    rng.shuffle(train); rng.shuffle(test)
    return train, test

def pct(x):
    return "  n/a" if x != x else f"{100*x:5.1f}%"   # x!=x catches NaN

def main():
    if not os.path.exists(DATA):
        gen.main(120, 60, 60, DATA)
    runs = list(group_runs(load_events(DATA)).values())
    train, test = split(runs)

    print(f"\nRuns: {len(runs)} total | train {len(train)} | test {len(test)}")
    print("Train = normal+script only. All agent runs are UNSEEN (held out).\n")

    detectors = {
        "Rule-based":        RuleBased(),
        "N-gram sequence":   NGramSequence(k=3.0),
        "Supervised (RF)":   Supervised("rf"),
    }

    header = f"{'Detector':<18} {'TPR script':>11} {'TPR agent':>10} {'gap':>7} {'FPR':>7} {'lat script':>11} {'lat agent':>10}"
    print(header); print("-" * len(header))
    for name, det in detectors.items():
        det.fit(train)
        r = evaluate_by_executor(det, test)
        ts, ta = r.get("TPR_script", float('nan')), r.get("TPR_agent", float('nan'))
        gap = ts - ta if (ts == ts and ta == ta) else float('nan')
        print(f"{name:<18} {pct(ts):>11} {pct(ta):>10} {pct(gap):>7} "
              f"{pct(r['FPR_overall']):>7} "
              f"{r.get('latency_script', float('nan')):>10.1f} "
              f"{r.get('latency_agent', float('nan')):>10.1f}")

    print("\nTPR = catch rate (higher better). FPR = false-alarm rate (lower better).")
    print("gap = TPR_script - TPR_agent. A big positive gap = detector is worse on agents.")
    print("lat = mean #API-calls until first alert (rule-based only; '-' / nan = run-level).")

    # RQ5 teaser: which behaviour features the supervised model leans on
    sup = Supervised("rf").fit(train)
    print("\nTop behaviour features (RQ5 starting point):")
    for name, imp in sup.importances()[:5]:
        print(f"   {name:<16} {imp:.3f}")

if __name__ == "__main__":
    main()
