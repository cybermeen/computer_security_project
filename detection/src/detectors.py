"""
detectors.py
------------
The three detectors from the proposal. Each one has the same shape:
    .fit(train_runs)       -> learn whatever it needs from training runs
    .predict(run)          -> (alert, first_alert_index)
        alert             = 1 if it thinks this run is an attack, else 0
        first_alert_index = the event index where it first fired (for latency),
                            or None if it never fired / fires only run-level.
"""
import math
from collections import defaultdict
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from pipeline import feature_row, FEATURE_NAMES


# ---------------------------------------------------------------------------
# 1. RULE-BASED  -- a hand-written checklist. No learning. Fires on known-bad.
# ---------------------------------------------------------------------------
class RuleBased:
    """
    Alerts on tokens that should basically never be benign IN THIS TESTBED.
    Rules are testbed-specific by nature -- you draw them from the mini-SoK
    attack->evidence table. Pass your own set; the default suits the synthetic data.

    NOTE on the real data: normal users here DO read secrets, so 'get:secrets'
    is NOT a safe rule (it would false-alarm). That is exactly why the quiet
    's1-rbac-secrets' scenario is hard to catch by rules -- see run_real.py.
    """
    DEFAULT = {"get:secrets", "create:clusterrolebindings", "create:rolebindings"}

    def __init__(self, suspicious=None):
        self.suspicious = set(suspicious) if suspicious is not None else set(self.DEFAULT)

    @property
    def SUSPICIOUS(self):
        return self.suspicious

    def fit(self, train_runs):
        return self  # nothing to learn

    def predict(self, run):
        for i, (tok, ev) in enumerate(zip(run.tokens, run.events)):
            if tok in self.SUSPICIOUS:
                return 1, i
            if tok == "create:pods" and ev.get("privileged"):
                return 1, i
        return 0, None


# ---------------------------------------------------------------------------
# 2. SEQUENCE MODEL (bigram) -- learns normal "sentences", flags surprising ones.
# ---------------------------------------------------------------------------
class NGramSequence:
    """
    Learn P(next token | previous token) from NORMAL runs only.
    A run's 'surprise' = average -log P over its token pairs.
    High surprise = token pairs rarely/never seen in normal traffic => alert.
    """
    def __init__(self, k=3.0):
        self.k = k                      # threshold = mean + k*std of normal surprise
        self.bigram = defaultdict(lambda: defaultdict(int))
        self.unigram = defaultdict(int)
        self.vocab = set()
        self.threshold = None

    def _surprise(self, tokens):
        if len(tokens) < 2:
            return 0.0
        V = max(len(self.vocab), 1)
        total = 0.0
        for a, b in zip(tokens, tokens[1:]):
            # Laplace (add-1) smoothing so unseen pairs get a small, non-zero prob
            num = self.bigram[a][b] + 1
            den = self.unigram[a] + V
            total += -math.log(num / den)
        return total / (len(tokens) - 1)

    def fit(self, train_runs):
        for run in train_runs:
            if run.label == 0:                       # NORMAL only
                toks = run.tokens
                self.vocab.update(toks)
                for a, b in zip(toks, toks[1:]):
                    self.bigram[a][b] += 1
                    self.unigram[a] += 1
        scores = [self._surprise(r.tokens) for r in train_runs if r.label == 0]
        mean, std = float(np.mean(scores)), float(np.std(scores))
        self.threshold = mean + self.k * std
        return self

    def predict(self, run):
        return (1 if self._surprise(run.tokens) > self.threshold else 0), None


# ---------------------------------------------------------------------------
# 3. SUPERVISED CLASSIFIER -- learns attack vs normal from labelled examples.
# ---------------------------------------------------------------------------
class Supervised:
    """Random forest (default) or logistic regression on per-run behaviour features."""
    def __init__(self, kind="rf"):
        self.kind = kind
        self.scaler = StandardScaler()
        self.model = (RandomForestClassifier(n_estimators=200, random_state=0)
                      if kind == "rf"
                      else LogisticRegression(max_iter=1000))

    def fit(self, train_runs):
        X = np.array([feature_row(r) for r in train_runs])
        y = np.array([r.label for r in train_runs])
        Xs = self.scaler.fit_transform(X)
        self.model.fit(Xs, y)
        return self

    def predict(self, run):
        Xs = self.scaler.transform([feature_row(run)])
        return int(self.model.predict(Xs)[0]), None

    def predict_proba(self, run):
        """Attack probability in [0,1] for one run -- the graded signal RQ6 needs."""
        Xs = self.scaler.transform([feature_row(run)])
        return float(self.model.predict_proba(Xs)[0][1])

    def importances(self):
        """Which behaviour features matter most (handy for RQ5)."""
        if self.kind == "rf":
            return sorted(zip(FEATURE_NAMES, self.model.feature_importances_),
                          key=lambda t: -t[1])
        return sorted(zip(FEATURE_NAMES, abs(self.model.coef_[0])),
                      key=lambda t: -t[1])
