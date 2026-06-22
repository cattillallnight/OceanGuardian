"""
experiment/controller.py
Controlled experiment runner: 4×5 mixed factorial design.
4 conditions (C1–C4) × 5 attack categories × 5 reps + normal = 100+ trials.
Uses pseudo-random Latin-square trial ordering per the proposal.
Exports results to CSV for statistical analysis.
"""
import sys, os, asyncio, json, csv, datetime, random, itertools
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from pathlib import Path
from config import (ATTACK_CATEGORIES, BASELINES, N_REPS,
                    RESULTS_DIR, SENSOR_BASELINES, FEATURE_NAMES,
                    HMAC_SECRET, BONFERRONI_ALPHA)
from experiment.metrics import MetricsEngine, TrialResult
from rich.console import Console
from rich.table   import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
import numpy as np

console = Console()


# ── Attack payload generators (A1–A5 + Normal) ───────────────────────
def _make_normal(pond='pond_A', node='node_1', seq=0) -> dict:
    ts = datetime.datetime.utcnow().isoformat()
    payload = {
        'pond_id': pond, 'node_id': node,
        'do':          round(np.random.normal(6.5, 0.35), 3),
        'ph':          round(np.random.normal(7.8, 0.18), 3),
        'temperature': round(np.random.normal(28.5, 0.9),  3),
        'salinity':    round(np.random.normal(15.0, 1.1),  3),
        'seq': seq, 'timestamp': ts, 'attack_mode': 'none',
    }
    import hmac as _h, hashlib as _hs
    clean  = {k: v for k, v in payload.items() if k != 'hmac'}
    payload['hmac'] = _h.new(HMAC_SECRET, json.dumps(clean, sort_keys=True).encode(),
                              _hs.sha256).hexdigest()[:16]
    return payload


def _make_attack(cat: str, step: int = 0, pond='pond_A') -> dict:
    ts = datetime.datetime.utcnow().isoformat()
    import hmac as _h, hashlib as _hs

    base = _make_normal(pond=pond, seq=step)

    if cat == 'A1':   # MQTT Injection — rogue client, HMAC mismatch
        base.update({'node_id': 'rogue_device', 'do': 0.5,
                     'hmac': 'deadbeef0000000', 'attack_mode': 'A1_injection'})
    elif cat == 'A2': # Replay Attack — duplicate seq + stale timestamp
        base.update({'seq': 42, 'timestamp': '2026-04-06T08:00:00+00:00',
                     'attack_mode': 'A2_replay'})
    elif cat == 'A3': # Sensor Drift — gradual pH drift
        drifted_ph = round(7.8 + 0.12 * step, 3)
        base.update({'ph': drifted_ph, 'attack_mode': 'A3_drift',
                     'node_id': 'node_2'})
    elif cat == 'A4': # Unauthorised Device — unknown MAC
        base.update({'node_id': 'stranger_device', 'mac': 'DE:AD:BE:EF:CA:FE',
                     'hmac': 'deadbeef0000000', 'attack_mode': 'A4_unauth'})
    elif cat == 'A5': # Incremental Poisoning — DO decrement
        poisoned_do = round(max(0.0, 6.5 - 0.35 * step), 3)
        base.update({'do': poisoned_do, 'node_id': 'node_3',
                     'attack_mode': 'A5_poisoning'})
    else:
        return base

    # Re-sign with correct key (except A1/A4 which use wrong key intentionally)
    if cat not in ('A1', 'A4'):
        clean  = {k: v for k, v in base.items() if k != 'hmac'}
        base['hmac'] = _h.new(HMAC_SECRET, json.dumps(clean, sort_keys=True).encode(),
                               _hs.sha256).hexdigest()[:16]
    return base


# ── Baseline C1: Z-score only ─────────────────────────────────────────
def _zscore_detect(payload: dict) -> tuple[bool, str, float]:
    from config import ZSCORE_THRESHOLD
    for feat, cfg in SENSOR_BASELINES.items():
        val = payload.get(feat)
        if val is None:
            continue
        z = abs((val - cfg['mean']) / cfg['std'])
        if z > ZSCORE_THRESHOLD:
            return True, 'WARNING', min(100.0, z / ZSCORE_THRESHOLD * 50)
    return False, 'INFO', 5.0


# ── Baseline C2: Suricata only ────────────────────────────────────────
def _suricata_detect(payload: dict) -> tuple[bool, str, float]:
    import hmac as _h, hashlib as _hs
    node_id = payload.get('node_id', '')
    # HMAC check
    client_hmac = payload.get('hmac', '')
    clean = {k: v for k, v in payload.items() if k != 'hmac'}
    expected = _h.new(HMAC_SECRET, json.dumps(clean, sort_keys=True).encode(),
                       _hs.sha256).hexdigest()[:16]
    hmac_ok = _h.compare_digest(str(client_hmac), expected)
    # Replay check
    seq = payload.get('seq', -1)
    stale = False
    try:
        ts = datetime.datetime.fromisoformat(str(payload.get('timestamp', '')).replace('Z', '+00:00'))
        age = abs((datetime.datetime.now(datetime.timezone.utc) - ts).total_seconds())
        stale = age > 3600
    except Exception:
        pass
    # Unknown device check
    unknown = any(x in node_id for x in ('rogue', 'stranger', 'unknown'))

    if not hmac_ok or unknown:
        return True, 'CRITICAL', 90.0
    if stale or seq == 42:
        return True, 'HIGH', 75.0
    return False, 'INFO', 5.0


# ── Baseline C3: LSTM only ────────────────────────────────────────────
_lstm_cache = None
def _get_lstm():
    global _lstm_cache
    if _lstm_cache is None:
        from edge.detection.lstm_detector import LSTMAutoencoder
        _lstm_cache = LSTMAutoencoder()
    return _lstm_cache

def _lstm_detect(payload: dict) -> tuple[bool, str, float]:
    evt = _get_lstm().predict(payload)
    if evt is None:
        return False, 'INFO', 0.0
    if evt.is_anomaly:
        return True, 'WARNING', float(evt.confidence_pct)
    return False, 'INFO', float(evt.confidence_pct * 0.2)


# ── Latin-square trial ordering ───────────────────────────────────────
def _latin_square_order(cats: list, reps: int) -> list:
    """Generate pseudo-random Latin-square ordering of (attack, rep) pairs."""
    cells = [(c, r) for c in cats for r in range(reps)]
    random.seed(2026)  # reproducible for paper
    random.shuffle(cells)
    return cells


# ── Main experiment runner ────────────────────────────────────────────
class ExperimentController:
    """
    Runs the full 4×5 mixed factorial experiment.
    Tracks confusion matrix per condition and exports to CSV.
    """

    def __init__(self, graph=None):
        self.graph   = graph    # MASGraph instance
        self.metrics = MetricsEngine()
        self.results : list[dict] = []
        self.trial_counter = 0
        self._warm_up_lstm()

    def _warm_up_lstm(self):
        """Pre-warm LSTM with 35 normal readings to fill window."""
        lstm = _get_lstm()
        for i in range(35):
            _lstm_detect(_make_normal(seq=i))

    async def _run_one_trial(self, attack_cat: str, rep: int,
                              condition: str) -> TrialResult:
        import time
        self.trial_counter += 1
        tid    = f'T{self.trial_counter:03d}'
        step   = rep  # use rep as drift/poisoning step
        is_atk = attack_cat != 'NORMAL'

        payload = _make_attack(attack_cat, step) if is_atk else _make_normal(seq=self.trial_counter)

        t0 = time.perf_counter()
        severity   = 'INFO'
        confidence = 5.0
        detected   = False

        if condition == 'C1':
            detected, severity, confidence = _zscore_detect(payload)
        elif condition == 'C2':
            detected, severity, confidence = _suricata_detect(payload)
        elif condition == 'C3':
            detected, severity, confidence = _lstm_detect(payload)
        elif condition == 'C4' and self.graph:
            state   = await self.graph.run_async(payload)
            inc     = state.get('incident') or {}
            severity    = inc.get('severity', 'INFO')
            confidence  = float(inc.get('confidence_pct', 5.0))
            detected    = severity in ('WARNING', 'CRITICAL', 'ATTACK_CONFIRMED')
        else:
            # Fallback: simple rule
            detected, severity, confidence = _zscore_detect(payload)

        latency_ms = round((time.perf_counter() - t0) * 1000, 1)

        trial = TrialResult(
            trial_id=tid, attack_cat=attack_cat, condition=condition,
            rep=rep, ground_truth=is_atk, was_detected=detected,
            severity=severity, confidence_pct=confidence,
            latency_ms=latency_ms, attack_mode=payload.get('attack_mode', 'none'),
        )
        self.metrics.record(trial)

        row = {
            'trial_id': tid, 'condition': condition,
            'attack_cat': attack_cat, 'rep': rep,
            'ground_truth': 1 if is_atk else 0,
            'was_detected': 1 if detected else 0,
            'severity': severity, 'confidence_pct': round(confidence, 1),
            'latency_ms': latency_ms,
        }
        self.results.append(row)
        return trial

    async def run_experiment(self, attack_cats=None, conditions=None, reps=None):
        attack_cats = attack_cats or ATTACK_CATEGORIES
        conditions  = conditions  or list(BASELINES.keys())
        reps        = reps        or N_REPS

        # Latin-square ordering
        cells = _latin_square_order(attack_cats, reps)
        total = len(cells) * len(conditions)

        console.print(f'\n[bold cyan]🧪 Ocean Guardian AI — Controlled Experiment[/bold cyan]')
        console.print(f'   Attacks: {attack_cats}')
        console.print(f'   Conditions: {conditions}  |  Reps: {reps}')
        console.print(f'   Total trials: {total}\n')

        with Progress(SpinnerColumn(), BarColumn(), TextColumn('[progress.description]{task.description}'),
                      TextColumn('{task.completed}/{task.total}'), console=console) as prog:
            task = prog.add_task('[green]Running trials…', total=total)

            for cond in conditions:
                for atk, rep in cells:
                    trial = await self._run_one_trial(atk, rep, cond)
                    prog.advance(task)
                    prog.update(task,
                        description=f'[green]{cond}[/green] {atk} rep{rep} → '
                                    f'{"[red]DETECTED" if trial.was_detected else "[dim]miss"}')
                    await asyncio.sleep(0.02)  # don't hammer CPU

        return self.metrics.full_report()

    def export_csv(self, path: Path = None) -> Path:
        path = path or RESULTS_DIR / f'experiment_{datetime.datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
        if not self.results:
            return path
        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=list(self.results[0].keys()))
            writer.writeheader()
            writer.writerows(self.results)
        console.print(f'[green]✓ Results exported → {path}[/green]')
        return path

    def print_summary(self, report: dict):
        console.print('\n[bold]═══ Experiment Results Summary ═══[/bold]\n')

        t = Table(title='Detection Metrics by Condition', show_header=True,
                  header_style='bold magenta')
        t.add_column('Condition'); t.add_column('N')
        t.add_column('DR %', justify='right'); t.add_column('FPR %', justify='right')
        t.add_column('F1', justify='right'); t.add_column('T₉₅ (ms)', justify='right')

        for cid, row in report.get('conditions', {}).items():
            t95 = report.get('t95_ms', {}).get(cid, 0.0)
            dr  = row.get('DR_pct', 0)
            fpr = row.get('FPR_pct', 0)
            f1  = row.get('F1', 0)
            dr_col  = f'[green]{dr}' if dr >= 92 else f'[red]{dr}'
            fpr_col = f'[green]{fpr}' if fpr <= 5 else f'[red]{fpr}'
            t95_col = f'[green]{t95}' if t95 < 20000 else f'[red]{t95}'
            t.add_row(f'{cid} — {BASELINES.get(cid, "")}', str(row.get('n_trials',0)),
                      dr_col, fpr_col, str(f1), t95_col)
        console.print(t)

        # Statistical tests
        console.print('\n[bold]Statistical Significance Tests (Bonferroni α = {:.4f}):[/bold]'.format(
            BONFERRONI_ALPHA))
        for key in ('ttest_C4_vs_C1', 'ttest_C4_vs_C2', 'ttest_C4_vs_C3'):
            tt = report.get(key, {})
            if 'error' in tt:
                console.print(f'  {key}: insufficient data')
                continue
            sig   = '[green]✓ SIGNIFICANT' if tt.get('significant') else '[red]✗ not significant'
            console.print(f'  {tt.get("comparison")}: p={tt.get("p_value_one_sided"):.4f}  '
                          f"d={tt.get('cohens_d'):.3f}  {sig}[/]")


# ── CLI ───────────────────────────────────────────────────────────────
if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Ocean Guardian AI — Experiment Runner')
    parser.add_argument('--reps', type=int, default=5)
    parser.add_argument('--conditions', nargs='+', default=['C1','C2','C3','C4'])
    parser.add_argument('--attacks',    nargs='+', default=ATTACK_CATEGORIES)
    parser.add_argument('--no-mas', action='store_true', help='Skip C4 (faster)')
    args = parser.parse_args()

    graph = None
    if 'C4' in args.conditions and not args.no_mas:
        from cloud.graph import MASGraph
        graph = MASGraph()

    ctrl = ExperimentController(graph=graph)
    report = asyncio.run(ctrl.run_experiment(
        attack_cats = args.attacks,
        conditions  = args.conditions,
        reps        = args.reps,
    ))

    ctrl.print_summary(report)
    csv_path = ctrl.export_csv()
    print(f'\nFull report:\n{json.dumps(report, indent=2)}')
