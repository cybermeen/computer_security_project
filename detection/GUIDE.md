# Your part, explained simply — Detection & Evaluation

This is the whole of your slice (RQ2–RQ6) in plain language, with the formulas
given twice: once the formal way, once the everyday way. It now runs on the
**real dataset** (500 normal, 450 scripted-attack, 60 agent-attack runs). Read it
top to bottom once; after that it's a reference. The numbers-in-one-place version
of the findings is `results/REPORT.md`.

---

## 1. The big picture

The dataset-collection member produced **audit logs**: a long list of every API
call made to the cluster, tagged with which kind of actor made it (`normal`,
`script`, or `agent`). Your job is to answer: **can we tell the attacks apart
from normal activity — and does it get harder when the attacker is an AI agent
instead of a script?**

Everything you build is this one assembly line:

```
audit events  →  grouped into "runs"  →  each run turned into numbers + a token sequence
              →  3 detectors score each run  →  measure catch-rate vs false-alarm-rate
              →  compare script vs agent
```

You own everything from "grouped into runs" onward. The person collecting data
owns everything before it. The format in section 2 is the handshake between you.

---

## 2. The data format the loader reads

The real export is one line of JSON per audit event. The run information is
nested under a `_run` object, like this:

```json
{"ts": "2026-12-04T05:34:14Z", "verb": "get", "resource": "secrets",
 "code": 200, "_run": {"run_id": "s1-...", "scenario": "s1-rbac-secrets",
 "executor": "script"}}
```

| field | meaning |
|-------|---------|
| `_run.run_id` | groups events into one run (your detectors work per run) |
| `_run.executor` | `normal` / `script` / `agent` |
| `_run.scenario` | `s1-rbac-secrets`, `s2-privileged-pod`, `s3-hostpath`, or `normal` |
| `ts` | timestamp (ISO string in the real data) |
| `verb` | get / list / create / patch / … |
| `resource` | pods / secrets / namespaces / … (sometimes a raw URL path like `/openapi/v3`) |
| `code` | HTTP status: 200/201 ok, 403 forbidden, 404 not found |

Two things worth knowing, both already handled in `load_events` (in
`pipeline.py`):

- **There is no `label` field.** The loader derives it: `executor != "normal"`
  means it's an attack. So you never had to hand-label anything.
- **It also reads the old synthetic flat format** (where `code` was called
  `responseCode` and the run fields weren't nested). You don't need that anymore,
  but it means the same code runs on both without edits.

---

## 3. How to run it

```bash
pip install -r requirements.txt
python src/run_full.py data/labeled_events_all.jsonl   # full RQ2–RQ5 evaluation
python src/plots.py                                     # regenerates the figures
```

`run_full.py` prints the tables, saves them to `results/` as CSVs plus a
`findings.txt`, and `plots.py` turns those into the PNGs. (There's also an older
`make_synthetic_data.py` + `run_demo.py` pair — that was the fake-data scaffold I
built *before* the real data existed, kept only for reference. You can ignore it.)

---

## 4. Three building blocks: runs, tokens, features

- **Run** — all the events sharing a `run_id`, sorted by time. One attack
  attempt = one run. Your unit of analysis.
- **Token** — `verb:resource` glued together, e.g. `get:secrets`. A run becomes
  a *sentence* of tokens. (Used by the rule-based and sequence detectors.)
- **Features** — a run boiled down to a *row of numbers*: how many calls, how
  many errors, how spread-out the timing is, etc. (Used by the classifier.)

A deliberate choice: the feature row describes **how the actor behaved**, not
**what it touched**. That separation is what lets you measure whether a detector
trained on scripts still works on agents.

---

## 5. Detector 1 — Rule-based (the checklist)

**Plain:** a short list of "if you ever see this, sound the alarm" rules. For this
testbed the rules are *creating a pod*, *listing namespaces*, *probing your own
permissions* (`selfsubjectrulesreviews`), and *creating role bindings* — actions
normal users here never do. No learning; you write the rules by hand from the
mini-SoK tables.

**Important:** the rules deliberately do **not** include *reading a secret*,
because normal users in this dataset read secrets too — so that rule would cause
constant false alarms. The cost of leaving it out is that the quiet
`s1-rbac-secrets` script (which only reads secrets) gets missed. That trade-off
is a finding, not a bug (see section 9).

**Strength:** simple, explainable, catches the *action* regardless of who did it.
**Weakness:** blind to anything you didn't write a rule for.

No formula here — it's literally `if token in suspicious_set: alert`.

---

## 6. Detector 2 — Sequence model (n-gram)

**Plain:** learn what a *normal* sentence of tokens sounds like, then flag runs
full of word-pairs you've never heard in normal traffic. Like noticing
"the the cat create secrets" doesn't sound like normal speech.

It learns from **normal runs only**, so anything attack-shaped looks strange.

**The formula — formal:** for a sequence of tokens `t₁ t₂ … tₙ`, a bigram model
estimates the probability of each token given the one before it:

```
P(sequence) = Π  P(tᵢ | tᵢ₋₁)
```

and we score a run by its average **surprise** (negative log-probability):

```
surprise = (1 / (n-1)) · Σ  −log P(tᵢ | tᵢ₋₁)
```

with Laplace (add-one) smoothing so a never-seen pair gets a small non-zero
probability instead of zero:

```
P(b | a) = (count(a→b) + 1) / (count(a) + V)        V = vocabulary size
```

**The formula — plain:**
- `P(b | a)` = "out of all the times token *a* appeared, how often was it
  followed by *b*?" High = familiar, low = rare.
- Multiplying those chances along the run gives the chance of the *whole*
  sentence. Rare sentences get a tiny number.
- `−log(...)` flips "tiny probability" into "big surprise", and we average it so
  long and short runs are comparable.
- The "+1 / +V" is just insurance: a brand-new pair shouldn't crash the maths by
  being probability zero; we pretend we'd seen everything once.

A run is flagged when its surprise is higher than normal traffic ever reaches
(we set the line at `mean + 3·standard-deviations` of normal runs' surprise).

> One limitation this averaging has on the real data: agent runs are long (up to
> 70 calls) and padded with ordinary reads, which *dilutes* the average surprise
> and can push a genuine attack below the line. Switching to *max* or *summed*
> surprise would likely fix that — a good follow-up if you have time.

---

## 7. Detector 3 — Supervised classifier

**Plain:** show a model lots of labelled runs (normal vs attack), described by
their feature rows, and let it learn the pattern that separates them. Then it
labels new runs on its own. We use a random forest (a crowd of decision trees
voting); logistic regression is the simpler alternative.

**The formula — formal (logistic regression version):** each run is a feature
vector **x**; the model has weights **w** and bias `b`, and predicts

```
p(attack | x) = σ(w·x + b)        where   σ(z) = 1 / (1 + e^(−z))
```

It's trained by minimising cross-entropy loss over the labelled runs:

```
L = −(1/N) Σ [ yᵢ·log(pᵢ) + (1−yᵢ)·log(1−pᵢ) ]
```

**The formula — plain:**
- `w·x + b` = a weighted vote: each feature is multiplied by how much it
  matters, then summed. Big positive total leans "attack".
- `σ(...)` (the **sigmoid**) squashes that total into a 0–1 number you can read
  as a probability. Above 0.5 → call it an attack.
- The loss `L` is just the training goal: it's small when the model's
  probabilities match the true labels, large when confident-and-wrong. Training
  nudges the weights to make `L` small.

A random forest doesn't use this equation — it splits on feature thresholds
("errors > 5?") — but the inputs (your feature rows) and outputs (attack / not)
are identical, so you can swap between them freely.

---

## 8. Evaluation — did it actually work?

Two headline numbers, plus latency.

**TPR (True Positive Rate = catch rate)**

```
TPR = TP / (TP + FN)
```
Plain: of all the runs that *really were* attacks, what fraction did the alarm
catch? Higher is better. (`TP` = caught attacks, `FN` = missed attacks.)

**FPR (False Positive Rate = false-alarm rate)**

```
FPR = FP / (FP + TN)
```
Plain: of all the runs that were *really normal*, what fraction did the alarm
wrongly flag? Lower is better. (`FP` = false alarms, `TN` = correctly-ignored
normal runs.)

Why both? An alarm that screams at everything has a perfect catch rate (TPR=100%)
and a useless false-alarm rate (FPR=100%). You always read them together.

**Detection latency** — of the attacks you *did* catch, how many API calls
happened before the first alert fired. Smaller = you caught it earlier. The
rule-based detector gives this naturally (it fires on a specific event); the
run-level detectors score the whole run at once, so latency is "n/a" for them.

**The transfer test (RQ3 — the heart of the study):** train a detector on
`normal + script` only, never showing it an agent. Then compare its TPR on
scripts vs its TPR on agents. The drop between them is the *transfer gap*. A big
gap would mean "detectors tuned on scripts miss agents."

---

## 9. What the real results actually show

Full numbers and figures are in `results/` (`REPORT.md`, `fig_transfer.png`,
`fig_by_scenario.png`, `fig_features.png`). The short version:

**The study's main hypothesis — that detectors tuned on scripts would miss LLM
agents — did NOT hold in this testbed. If anything, agents were *easier* to
catch.** That is a legitimate, reportable result; the proposal explicitly treats
"no meaningful difference" as valid.

**RQ3, the transfer test** (trained on normal+script, tested on unseen agents):

| Detector | TPR scripts | TPR agents | gap |
|----------|-------------|------------|-----|
| Rule-based | 77% | **100%** | −23% (agents *easier*) |
| N-gram sequence | 84% | 75% | +9% (agents slightly harder) |
| Supervised (RF) | 100% | 100% | 0% |

- **Rule-based catches agents better.** An agent explores before it strikes —
  listing namespaces, probing permissions, creating pods — and that noise trips
  content rules that the quiet scripted `s1-rbac-secrets` slips past. Exploration
  is a liability for the attacker here, not camouflage.
- **N-gram shows a small gap the other way**, but that's the averaging-dilution
  limitation from section 6, not real stealth.

**The caveat that matters most:** the supervised detector scoring 100%
everywhere, and an agent-vs-script classifier hitting 99.8% (RQ5), both point to
the same thing — in this dataset the three executor types have very different run
*shapes* (normal = 2–5 calls, never creates; scripts = 6–16; agents = long,
exploration-heavy). So almost everything is separable by trivial features (length,
"did it create") rather than real attack understanding. **You cannot claim the
detectors are robust** — the testbed made it too easy. The honest recommendation:
more varied/longer normal traffic and a stealthier attack variant.

---

## 10. Your roadmap, RQ by RQ

| RQ | What it asks | Status |
|----|--------------|--------|
| RQ2 | Do the detectors catch scripted vs agent attacks? | ✅ done (`fig_by_scenario.png`) |
| RQ3 | Does a script-trained detector transfer to agents? | ✅ done (`fig_transfer.png`) |
| RQ4 | Does adding agent traces to training close the gap? | ✅ done — there was no gap to close (supervised already 100%); see REPORT |
| RQ5 | Which behaviours separate agents from scripts? | ✅ done — 99.8% separable; top features `frac_get`, `n_create`, `mean_gap` (`fig_features.png`) |
| RQ6 | Can an agent learn to evade a fixed detector? | 🤝 your side is shipped — the frozen detector + `score_one_run()` are in the folder; the teammate runs the agent loop against them |

RQ2–RQ5 are complete in `run_full.py`. For RQ6, your contribution is the **frozen
target** (`results/frozen_detector.pkl`, the supervised RF trained on
normal+script only) plus the **scoring interface** (`src/score_run.py`). The
teammate running the agent calls `score_one_run(events)` after each attempt to
feed the agent whether it was caught (alert = attack-probability ≥ 0.5). The
agent-loop itself lives on their side, not here.

> Honest heads-up to put in the write-up: because this RF leans on run *shape*
> (length, "did it create"), the agent will probably learn to evade it by keeping
> runs short and avoiding obvious creates — i.e. by *mimicking normal shape*. That
> is a genuine RQ6 finding about this detector, not a failure of the pilot.

---

## 11. How your work plugs into the team

**What you consume:** the labelled runs (section 2). That's your only dependency
on the dataset member.

**What you produce for the team / the paper:**
1. **The results tables** — `results/rq2_by_scenario.csv`, `rq3_transfer.csv`,
   `rq5_features.csv`. These *are* the answers to RQ2–RQ5.
2. **The figures** — `results/fig_transfer.png`, `fig_by_scenario.png`,
   `fig_features.png`, ready to drop into the report.
3. **The write-up** — `results/REPORT.md`, which the technical-article writer can
   quote directly.

**Repo layout for a clean handoff:**
```
repo/
  mini-sok/        # teammate: taxonomy + detection-approaches tables
  testbed/         # teammate: kind config, audit policy, attack scripts, agent
  data/            # shared: the released labelled dataset
  detection/       # YOU: this whole folder
    src/ ...
    results/       # your output tables, figures, and REPORT.md
```

**Git, lightly:** commit your `detection/` folder; your code reads only from the
shared data file and writes only into `detection/results/`, so it never collides
with your teammates' folders.

**The mini-SoK link:** your rule-based rules come from your teammate's
attack→audit-evidence table. If they refine that table, update `REAL_RULES` in
`run_full.py` to match.

---

## 12. If the data is ever updated or regenerated

1. Drop the new `.jsonl` into `data/`.
2. If its field names differ from section 2, adjust **only** `load_events` in
   `pipeline.py`.
3. Re-run `python src/run_full.py data/<newfile>.jsonl` then `python src/plots.py`.

Everything else — features, detectors, scoring, figures — stays the same.
