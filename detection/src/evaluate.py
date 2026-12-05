"""
evaluate.py
-----------
Scoring. Given a detector and a set of test runs, compute:
  TPR (catch rate)      = of real attacks, the fraction alerted
  FPR (false-alarm rate)= of normal runs, the fraction wrongly alerted
  latency               = mean events-until-first-alert on caught attacks
We compute these per executor so we can compare script vs agent.
"""
import numpy as np

def confusion(detector, runs):
    """Return raw counts tp, fp, tn, fn plus latency samples."""
    tp = fp = tn = fn = 0
    latencies = []
    for r in runs:
        alert, idx = detector.predict(r)
        if r.label == 1:                      # truly an attack
            if alert:
                tp += 1
                if idx is not None:
                    latencies.append(idx + 1)  # #calls until first alert
            else:
                fn += 1
        else:                                  # truly normal
            if alert: fp += 1
            else:     tn += 1
    return tp, fp, tn, fn, latencies

def rates(tp, fp, tn, fn):
    tpr = tp / (tp + fn) if (tp + fn) else float("nan")
    fpr = fp / (fp + tn) if (fp + tn) else float("nan")
    return tpr, fpr

def evaluate_by_scenario(detector, test_runs):
    """
    TPR for each attack scenario separately, plus one overall FPR from normals.
    Tells you WHICH attacks a detector catches and which it misses -- the most
    useful view when all your attacks are scripts (RQ2, per-scenario).
    """
    normals = [r for r in test_runs if r.label == 0]
    tp, fp, tn, fn, _ = confusion(detector, normals)
    _, fpr = rates(tp, fp, tn, fn)
    out = {"FPR_overall": fpr}
    scenarios = sorted({r.scenario for r in test_runs if r.label == 1})
    for sc in scenarios:
        attacks = [r for r in test_runs if r.label == 1 and r.scenario == sc]
        tp, fp, tn, fn, lat = confusion(detector, attacks)
        tpr, _ = rates(tp, fp, tn, fn)
        out[f"TPR::{sc}"] = (tpr, len(attacks))
    return out


def evaluate_by_executor(detector, test_runs):
    """
    FPR is measured on ALL normal test runs.
    TPR is measured separately on script attacks and on agent attacks,
    which is exactly the script-vs-agent comparison the study is about.
    """
    normals = [r for r in test_runs if r.label == 0]
    out = {}
    # one shared FPR from the normal runs
    tp, fp, tn, fn, _ = confusion(detector, normals)
    _, fpr = rates(tp, fp, tn, fn)
    out["FPR_overall"] = fpr
    for ex in ("script", "agent"):
        attacks = [r for r in test_runs if r.label == 1 and r.executor == ex]
        if not attacks:
            continue
        tp, fp, tn, fn, lat = confusion(detector, attacks)
        tpr, _ = rates(tp, fp, tn, fn)
        out[f"TPR_{ex}"] = tpr
        out[f"latency_{ex}"] = float(np.mean(lat)) if lat else float("nan")
    return out
