"""
plots.py
--------
Turns the saved result CSVs into report-ready figures (PNG) in results/.
Run run_full.py first (it writes the CSVs), then: python src/plots.py

Colours: a blue/orange pair that stays distinguishable for colour-blind readers;
every bar is also direct-labelled, so identity never rests on colour alone.
"""
import os, csv, collections
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
SCRIPT, AGENT = "#3B6FB6", "#E1812C"      # CVD-safe pair
plt.rcParams.update({"font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True,
                     "grid.alpha": 0.25, "axes.axisbelow": True})

def _read(name):
    with open(os.path.join(RESULTS, name)) as f:
        return list(csv.DictReader(f))

def _label(ax, bars):
    for b in bars:
        ax.text(b.get_x()+b.get_width()/2, b.get_height()+2,
                f"{b.get_height():.0f}", ha="center", va="bottom", fontsize=8)

# --- Figure 1: RQ3 transfer gap ------------------------------------------
def fig_transfer():
    rows = _read("rq3_transfer.csv")
    dets = [r["detector"] for r in rows]
    s = [float(r["TPR_script"])*100 for r in rows]
    a = [float(r["TPR_agent"])*100 for r in rows]
    x = range(len(dets)); w = 0.38
    fig, ax = plt.subplots(figsize=(7, 4.2))
    b1 = ax.bar([i-w/2 for i in x], s, w, label="scripted attacks", color=SCRIPT)
    b2 = ax.bar([i+w/2 for i in x], a, w, label="agent attacks", color=AGENT)
    _label(ax, b1); _label(ax, b2)
    ax.set_xticks(list(x)); ax.set_xticklabels(dets)
    ax.set_ylim(0, 108); ax.set_ylabel("catch rate (TPR %)")
    ax.set_title("Detectors trained on scripts only: do they still catch agents?")
    ax.legend(frameon=False, loc="lower right")
    fig.tight_layout(); fig.savefig(os.path.join(RESULTS, "fig_transfer.png"), dpi=150)
    print("wrote results/fig_transfer.png")

# --- Figure 2: RQ2 per scenario (one panel per detector) -----------------
def fig_by_scenario():
    rows = _read("rq2_by_scenario.csv")
    dets = sorted({r["detector"] for r in rows})
    scens = sorted({r["scenario"] for r in rows})
    lut = {(r["detector"], r["executor"], r["scenario"]): float(r["TPR"])*100 for r in rows}
    fig, axes = plt.subplots(1, len(dets), figsize=(12, 4), sharey=True)
    x = range(len(scens)); w = 0.38
    for ax, det in zip(axes, dets):
        s = [lut.get((det,"script",sc), 0) for sc in scens]
        a = [lut.get((det,"agent", sc), 0) for sc in scens]
        b1 = ax.bar([i-w/2 for i in x], s, w, label="script", color=SCRIPT)
        b2 = ax.bar([i+w/2 for i in x], a, w, label="agent", color=AGENT)
        _label(ax, b1); _label(ax, b2)
        ax.set_xticks(list(x))
        ax.set_xticklabels([s.replace("-", "-\n") for s in scens], fontsize=8)
        ax.set_title(det, fontsize=10); ax.set_ylim(0, 112)
    axes[0].set_ylabel("catch rate (TPR %)")
    axes[-1].legend(frameon=False, loc="lower right", fontsize=8)
    fig.suptitle("Catch rate by scenario and attacker type", y=1.02)
    fig.tight_layout(); fig.savefig(os.path.join(RESULTS, "fig_by_scenario.png"),
                                    dpi=150, bbox_inches="tight")
    print("wrote results/fig_by_scenario.png")

# --- Figure 3: RQ5 what separates agents from scripts --------------------
def fig_features():
    rows = _read("rq5_features.csv")[:6][::-1]
    names = [r["feature"] for r in rows]
    imp = [float(r["importance"]) for r in rows]
    fig, ax = plt.subplots(figsize=(7, 3.6))
    bars = ax.barh(names, imp, color=AGENT)
    for b in bars:
        ax.text(b.get_width()+0.003, b.get_y()+b.get_height()/2,
                f"{b.get_width():.2f}", va="center", fontsize=8)
    ax.set_xlabel("importance (how much it separates agent from script)")
    ax.set_title("What makes an agent run look different from a script")
    fig.tight_layout(); fig.savefig(os.path.join(RESULTS, "fig_features.png"), dpi=150)
    print("wrote results/fig_features.png")

if __name__ == "__main__":
    fig_transfer(); fig_by_scenario(); fig_features()
