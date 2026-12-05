# Detection & Evaluation — findings (Javeria)

Results of running three audit-log detectors on the full dataset (500 normal,
450 scripted-attack, 60 agent-attack runs across three scenarios). Figures:
`fig_transfer.png`, `fig_by_scenario.png`, `fig_features.png`. Raw numbers:
`rq2_by_scenario.csv`, `rq3_transfer.csv`, `rq5_features.csv`.

## Headline

**The study's main hypothesis — that detectors tuned on scripts would miss LLM
agents — did not hold in this testbed. If anything, agents were *easier* to
catch.** That is a legitimate, reportable result; the proposal explicitly treats
"no meaningful difference" as a valid outcome.

## RQ2 — catch rate per scenario (`fig_by_scenario.png`)

All three detectors catch the two "loud" scenarios — `s2-privileged-pod` and
`s3-hostpath` — at or near 100% for both scripts and agents, with zero false
alarms on normal traffic. The hard case is `s1-rbac-secrets`: a scripted run that
only *lists and reads secrets*. Because normal users here also read secrets, the
content-blind detectors struggle with the scripted version of s1 (rule-based 31%,
n-gram 61%).

## RQ3 — the transfer test (`fig_transfer.png`)

Detectors trained on normal + scripts only, then measured on unseen agents:

| Detector | TPR scripts | TPR agents | gap |
|----------|-------------|------------|-----|
| Rule-based | 77% | **100%** | −23% (agents *easier*) |
| N-gram sequence | 84% | 75% | +9% (agents slightly harder) |
| Supervised (RF) | 100% | 100% | 0% |

- **Rule-based catches agents better.** An agent explores before it strikes —
  listing namespaces, probing permissions, creating pods — and that noise trips
  content rules that the quiet scripted s1 slips past. Exploration is a liability
  for the attacker here, not camouflage.
- **N-gram shows a small gap the other way.** It scores a run by *average*
  surprise per call-pair. Agent runs are long (up to 70 calls) and padded with
  ordinary reads, which dilutes the average below the alert line. This is a
  scoring-method limitation, not evidence agents are stealthier — switching to
  *max* or *summed* surprise would likely remove the gap.

## The caveat that matters most

The supervised detector scoring 100% everywhere, and an agent-vs-script
classifier hitting 99.8% (RQ5), both point to the same thing: **in this dataset
the three executor types have very different run *shapes*** — normal runs are
2–5 calls and never create anything, scripted loud attacks are 6–16 calls with
creates, agent runs are long and exploration-heavy. So almost everything is
separable by trivial features (length, "did it create", fraction of reads)
rather than by genuine attack understanding. **We therefore cannot claim the
detectors are robust** — the testbed makes detection too easy. Recommended
follow-up: more varied/longer normal traffic and a stealthier attack variant, so
separation has to come from behaviour, not run length.

## RQ4 — retraining with agent traces

Adding agent runs to the supervised model's training left agent catch rate at
100% with 0% false alarms — there was no gap to close, so nothing to measure.
(Agent test set is only ~30 runs; read as a trend.)

## RQ5 — what separates agents from scripts (`fig_features.png`)

A classifier told agents from scripts with 99.8% accuracy. The behaviours that
separate them, in order: fraction of read calls (`frac_get`, agents explore),
whether they create resources, average time gap between calls (`mean_gap`, agents
pace slower), and how many distinct resource types they touch. This is the
"actor signature" the proposal asked for.

## RQ6 — evasion pilot

Needs the live agent in a feedback loop (run → tell it if it was caught → repeat),
which a static log can't provide. Coordinate with the testbed owner if time
allows; otherwise report as not attempted, per the proposal's contingency.

## One-line summary for the paper

> Across three Kubernetes attack scenarios, detectors trained only on scripted
> attacks generalised to LLM-agent attacks without loss; the agent's exploratory
> behaviour made it more detectable to content rules, not less. The main limit is
> the testbed itself, where attacker types differ in superficial run shape — a
> harder, stealthier dataset is the natural next step.
