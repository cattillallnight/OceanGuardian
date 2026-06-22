"""
experiment/metrics.py
Metrics engine: DR, FPR, Precision, Recall, F1, T₉₅, Cohen's d.
Supports 4-baseline comparison (C1=ZScore, C2=Suricata, C3=LSTM, C4=MAS).
"""
import numpy as np
from dataclasses import dataclass, field
from typing import Optional
from scipy import stats as scipy_stats


@dataclass
class TrialResult:
    """One experimental trial record."""
    trial_id:       str
    attack_cat:     str          # A1–A5 or NORMAL
    condition:      str          # C1–C4 (which baseline)
    rep:            int          # replication number
    ground_truth:   bool         # True = attack present
    was_detected:   bool         # True = system flagged as anomaly
    severity:       str          # INFO / WARNING / CRITICAL / ATTACK_CONFIRMED
    confidence_pct: float
    latency_ms:     float
    attack_mode:    str


@dataclass
class ConditionMetrics:
    """Aggregated metrics for one condition (e.g. C4 = Full MAS)."""
    condition:   str
    n_trials:    int
    tp: int = 0; fp: int = 0; tn: int = 0; fn: int = 0

    @property
    def dr(self) -> float:
        """Detection Rate = TP / (TP + FN)"""
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) > 0 else 0.0

    @property
    def fpr(self) -> float:
        """False Positive Rate = FP / (FP + TN)"""
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) > 0 else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) > 0 else 0.0

    @property
    def recall(self) -> float:
        return self.dr

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2*p*r / (p+r) if (p+r) > 0 else 0.0

    def to_dict(self) -> dict:
        return {
            'condition':   self.condition,
            'n_trials':    self.n_trials,
            'TP': self.tp, 'FP': self.fp, 'TN': self.tn, 'FN': self.fn,
            'DR_pct':      round(self.dr  * 100, 2),
            'FPR_pct':     round(self.fpr * 100, 2),
            'Precision':   round(self.precision, 4),
            'Recall':      round(self.recall,    4),
            'F1':          round(self.f1,        4),
        }


class MetricsEngine:
    """
    Tracks experimental results across 100 trials.
    Computes per-attack, per-condition metrics and statistical tests.
    """

    def __init__(self):
        self.trials:    list[TrialResult] = []
        self.latencies: dict[str, list]   = {'C1': [], 'C2': [], 'C3': [], 'C4': []}

    def record(self, trial: TrialResult):
        self.trials.append(trial)
        if trial.condition in self.latencies:
            self.latencies[trial.condition].append(trial.latency_ms)

    def compute_condition(self, condition: str) -> ConditionMetrics:
        subset = [t for t in self.trials if t.condition == condition]
        m = ConditionMetrics(condition=condition, n_trials=len(subset))
        for t in subset:
            if t.ground_truth and t.was_detected:  m.tp += 1
            elif not t.ground_truth and t.was_detected:  m.fp += 1
            elif not t.ground_truth and not t.was_detected:  m.tn += 1
            else:  m.fn += 1
        return m

    def compute_all_conditions(self) -> dict[str, ConditionMetrics]:
        return {c: self.compute_condition(c) for c in ['C1', 'C2', 'C3', 'C4']}

    def per_attack_metrics(self) -> dict:
        result = {}
        for atk in ['A1', 'A2', 'A3', 'A4', 'A5']:
            subset = [t for t in self.trials if t.attack_cat == atk]
            if not subset:
                continue
            m = ConditionMetrics(condition=f'C4_{atk}', n_trials=len(subset))
            for t in [x for x in subset if x.condition == 'C4']:
                if t.ground_truth and t.was_detected:  m.tp += 1
                elif not t.ground_truth and t.was_detected:  m.fp += 1
                elif not t.ground_truth and not t.was_detected:  m.tn += 1
                else:  m.fn += 1
            result[atk] = m.to_dict()
        return result

    def t95_latency(self, condition: str = 'C4') -> float:
        lats = self.latencies.get(condition, [])
        if not lats:
            return 0.0
        return float(np.percentile(lats, 95))

    def paired_ttest(self, cond_a: str, cond_b: str) -> dict:
        """One-sided paired t-test: H1: cond_b > cond_a in DR."""
        # Build matched pairs by trial index
        a_trials = {(t.attack_cat, t.rep): t for t in self.trials if t.condition == cond_a}
        b_trials = {(t.attack_cat, t.rep): t for t in self.trials if t.condition == cond_b}
        keys = set(a_trials) & set(b_trials)
        if len(keys) < 5:
            return {'error': 'fewer than 5 matched pairs'}
        a_vals = [float(a_trials[k].was_detected) for k in sorted(keys)]
        b_vals = [float(b_trials[k].was_detected) for k in sorted(keys)]
        diffs  = [b - a for b, a in zip(b_vals, a_vals)]
        t_stat, p_two = scipy_stats.ttest_rel(b_vals, a_vals)
        p_one  = p_two / 2 if t_stat > 0 else 1 - p_two / 2

        # Cohen's d
        d = np.mean(diffs) / (np.std(diffs, ddof=1) or 1)

        return {
            'comparison':  f'{cond_b} vs {cond_a}',
            't_statistic': round(float(t_stat), 4),
            'p_value_one_sided': round(float(p_one), 6),
            'cohens_d':    round(float(d), 4),
            'significant': p_one < 0.05,
            'n_pairs':     len(keys),
        }

    def full_report(self) -> dict:
        conditions = self.compute_all_conditions()
        return {
            'n_trials':    len(self.trials),
            'conditions':  {k: v.to_dict() for k, v in conditions.items()},
            'per_attack':  self.per_attack_metrics(),
            't95_ms':      {c: round(self.t95_latency(c), 1) for c in ['C1','C2','C3','C4']},
            'ttest_C4_vs_C1': self.paired_ttest('C1', 'C4'),
            'ttest_C4_vs_C2': self.paired_ttest('C2', 'C4'),
            'ttest_C4_vs_C3': self.paired_ttest('C3', 'C4'),
        }
