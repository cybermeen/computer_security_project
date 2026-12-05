# Detection & Evaluation (Javeria's part)

Detectors + evaluation for *"Same Attack, Different Attacker?"* — covers RQ2–RQ6.
Now runs on the **real dataset** (950 scripted/normal runs from Shiza + 60 agent
runs), not synthetic data. See `results/REPORT.md` for the findings.

## Run it
```bash
pip install -r requirements.txt
python src/run_full.py data/labeled_events_all.jsonl   # full RQ2–RQ5 evaluation
python src/plots.py                                     # regenerates the figures
```

## What's inside
| File | Does |
|------|------|
| `src/pipeline.py` | Loads events, groups into runs, computes per-run features + token sequences. Reads both the real export's nested format and the old synthetic flat format automatically. |
| `src/detectors.py` | The 3 detectors: rule-based, n-gram sequence, supervised classifier |
| `src/evaluate.py` | TPR / FPR / latency scoring helpers |
| `src/run_full.py` | **Main entry point.** Runs RQ2–RQ5 on the real dataset, saves CSVs + findings to `results/` |
| `src/plots.py` | Turns those CSVs into the report figures in `results/` |
| `src/freeze_detector.py` | Builds the frozen RQ6 target detector → `results/frozen_detector.pkl` |
| `src/score_run.py` | **RQ6 interface:** `load_detector()` + `score_one_run(events)` → alert yes/no |
| `results/frozen_detector.pkl` | The frozen detector itself (ships ready to load, no retraining) |
| `src/run_demo.py`, `src/make_synthetic_data.py` | Kept for reference/testing only — this is what the pipeline ran on *before* real data arrived. Not part of the actual results; safe to ignore or delete. |
| `src/run_real.py` | An earlier pass using only Shiza's first drop (no agent runs yet). Superseded by `run_full.py`; kept for history. |

## THE DATA CONTRACT (what the loader expects)
One JSON object per audit event, one event per line (`.jsonl`). The real
export nests run info under `_run`; `pipeline.py`'s `load_events` already
handles this format — nothing further to change:

| field | type | meaning |
|-------|------|---------|
| `run_id` | str | which run this event belongs to (how events get grouped) |
| `executor` | str | `normal` / `script` / `agent` |
| `scenario` | str | e.g. `s1-rbac-secrets`, `s2-privileged-pod`, `s3-hostpath` |
| `ts` | str/float | timestamp (ISO string in the real data, unix seconds in synthetic) |
| `verb` | str | get/list/watch/create/update/patch/delete |
| `resource` | str | pods/secrets/configmaps/clusterrolebindings/… |
| `code` | int | HTTP status (200/201 ok, 403 forbidden, …) — real data calls this `code`, not `responseCode` |

`label` (attack vs normal) isn't in the real file as its own field — the loader
derives it: `executor != "normal"` means attack. That's handled already.

## RQ6 handoff (for the evasion-pilot teammate)
The frozen target is the **supervised RandomForest** — the detector that scored
best in RQ2–RQ5 — trained on normal+script only (no agents), so evasion is
measured against the reported baseline. It's already serialized to
`results/frozen_detector.pkl`; no retraining needed.

```python
from score_run import load_detector, score_one_run
det = load_detector()                     # loads results/frozen_detector.pkl
score_one_run(run_events, det)
# -> {"alert": True/False, "probability": 0.0-1.0, "threshold": 0.5}
```

`run_events` is one run's events in this same format (list of dicts with
verb/resource/code/ts, `_run` optional). **"An alert fired" = probability ≥ 0.5.**
The `probability` is returned too, so the agent gets a graded signal to optimise
against, not just a yes/no.

