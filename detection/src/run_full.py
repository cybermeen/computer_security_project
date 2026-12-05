"""
run_full.py
-----------
The complete detection+evaluation study on the real dataset, now that agent
runs exist. Answers RQ2-RQ5 and writes results to detection/results/.

  RQ2  per-scenario, per-executor catch rate (script vs agent) + false alarms
  RQ3  THE transfer test: train on normal+script only, measure on agents
  RQ4  retrain with some agent traces mixed in -- does the gap close, at what FPR
  RQ5  what behaviour separates agents from scripts (classifier + feature weights)

RQ6 (evasion pilot) needs the live agent in a feedback loop, not a static log,
so it is coordinated with the testbed, not computed here.

Usage:  python src/run_full.py data/labeled_events_all.jsonl
"""
import os, sys, random, csv
sys.path.insert(0, os.path.dirname(__file__))
import numpy as np

from pipeline import load_events, group_runs, feature_row, FEATURE_NAMES
from detectors import RuleBased, NGramSequence, Supervised
from evaluate import confusion, rates

REAL_RULES = {"create:pods", "create:selfsubjectrulesreviews", "get:namespaces",
              "create:clusterrolebindings", "create:rolebindings"}
RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")

def pct(x):
    return "  n/a" if x != x else f"{100*x:5.1f}%"

def make_detectors():
    return {"Rule-based":      RuleBased(suspicious=REAL_RULES),
            "N-gram sequence": NGramSequence(k=3.0),
            "Supervised (RF)": Supervised("rf")}

def tpr_on(detector, runs):
    tp, fp, tn, fn, lat = confusion(detector, runs)
    tpr, _ = rates(tp, fp, tn, fn)
    return tpr, (np.mean(lat) if lat else float("nan"))

def main(path):
    os.makedirs(RESULTS, exist_ok=True)
    runs = list(group_runs(load_events(path)).values())
    by = lambda ex: [r for r in runs if r.executor == ex]
    normals, scripts, agents = by("normal"), by("script"), by("agent")
    print(f"\nLoaded {len(runs)} runs: {len(normals)} normal, "
          f"{len(scripts)} script, {len(agents)} agent")

    rng = random.Random(1)
    rng.shuffle(normals); rng.shuffle(scripts); rng.shuffle(agents)
    # split normals + scripts 60/40; ALL agents are test for RQ2/RQ3
    nn, ns = int(len(normals)*.6), int(len(scripts)*.6)
    train = normals[:nn] + scripts[:ns]
    test_normal, test_script = normals[nn:], scripts[ns:]
    scenarios = sorted({r.scenario for r in scripts})

    report = []
    def out(line=""):
        print(line); report.append(line)

    # ---- RQ2: per scenario x executor -----------------------------------
    out("\n=== RQ2  catch rate per scenario, script vs agent (FPR on normal) ===")
    dets = make_detectors()
    rows_csv = [["detector", "executor", "scenario", "TPR", "n", "FPR_overall"]]
    for name, det in dets.items():
        det.fit(train)
        tp, fp, tn, fn, _ = confusion(det, test_normal)
        _, fpr = rates(tp, fp, tn, fn)
        out(f"\n{name}   (false-alarm rate on normal: {pct(fpr)})")
        out(f"    {'scenario':<20}{'script':>12}{'agent':>12}")
        for sc in scenarios:
            s = [r for r in test_script if r.scenario == sc]
            a = [r for r in agents if r.scenario == sc]
            ts, _ = tpr_on(det, s); ta, _ = tpr_on(det, a)
            out(f"    {sc:<20}{pct(ts)+f' (n={len(s)})':>12}{pct(ta)+f' (n={len(a)})':>12}")
            rows_csv.append([name, "script", sc, f"{ts:.3f}", len(s), f"{fpr:.3f}"])
            rows_csv.append([name, "agent",  sc, f"{ta:.3f}", len(a), f"{fpr:.3f}"])

    # ---- RQ3: the transfer gap (overall) --------------------------------
    out("\n\n=== RQ3  transfer gap: trained on normal+script, tested on each ===")
    out(f"    {'detector':<18}{'TPR script':>12}{'TPR agent':>12}{'gap':>9}"
        f"{'lat script':>12}{'lat agent':>11}")
    gap_csv = [["detector", "TPR_script", "TPR_agent", "gap", "lat_script", "lat_agent"]]
    for name, det in dets.items():
        ts, ls = tpr_on(det, test_script)
        ta, la = tpr_on(det, agents)
        gap = ts - ta
        out(f"    {name:<18}{pct(ts):>12}{pct(ta):>12}{pct(gap):>9}"
            f"{ls:>12.1f}{la:>11.1f}")
        gap_csv.append([name, f"{ts:.3f}", f"{ta:.3f}", f"{gap:.3f}",
                        f"{ls:.2f}", f"{la:.2f}"])

    # ---- RQ4: retrain with agent traces ---------------------------------
    out("\n\n=== RQ4  does adding agent traces to training close the gap? ===")
    na = int(len(agents)*.5)
    agent_train, agent_test = agents[:na], agents[na:]
    base = Supervised("rf").fit(train)
    aug  = Supervised("rf").fit(train + agent_train)
    ta_base, _ = tpr_on(base, agent_test)
    ta_aug,  _ = tpr_on(aug,  agent_test)
    fpr_base = rates(*confusion(base, test_normal)[:4])[1]
    fpr_aug  = rates(*confusion(aug,  test_normal)[:4])[1]
    out(f"    (agent test set n={len(agent_test)}; small -- read as a trend, not a p-value)")
    out(f"    Supervised, NO agents in training : TPR agent {pct(ta_base)}  FPR {pct(fpr_base)}")
    out(f"    Supervised, agents ADDED to train : TPR agent {pct(ta_aug)}  FPR {pct(fpr_aug)}")

    # ---- RQ5: what separates agents from scripts ------------------------
    out("\n\n=== RQ5  which behaviours separate agents from scripts? ===")
    atk = scripts + agents
    X = np.array([feature_row(r) for r in atk])
    y = np.array([1 if r.executor == "agent" else 0 for r in atk])
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import cross_val_score
    clf = RandomForestClassifier(n_estimators=200, random_state=0)
    acc = cross_val_score(clf, X, y, cv=5).mean()
    clf.fit(X, y)
    out(f"    agent-vs-script classifier accuracy (5-fold): {pct(acc)}")
    out("    top separating features:")
    feat_ranked = sorted(zip(FEATURE_NAMES, clf.feature_importances_),
                         key=lambda t: -t[1])
    for n, imp in feat_ranked[:5]:
        out(f"       {n:<16}{imp:.3f}")
    with open(os.path.join(RESULTS, "rq5_features.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["feature", "importance"])
        w.writerows([[n, f"{i:.4f}"] for n, i in feat_ranked])

    # ---- save -----------------------------------------------------------
    with open(os.path.join(RESULTS, "rq2_by_scenario.csv"), "w", newline="") as f:
        csv.writer(f).writerows(rows_csv)
    with open(os.path.join(RESULTS, "rq3_transfer.csv"), "w", newline="") as f:
        csv.writer(f).writerows(gap_csv)
    with open(os.path.join(RESULTS, "findings.txt"), "w") as f:
        f.write("\n".join(report))
    out(f"\n\nSaved: results/rq2_by_scenario.csv, rq3_transfer.csv, findings.txt")

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "data/labeled_events_all.jsonl"
    main(path)
