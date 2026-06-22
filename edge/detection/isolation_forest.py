"""
edge/detection/isolation_forest.py
Multivariate anomaly detection using Isolation Forest + SHAP explanations.
Runs on edge gateway (Raspberry Pi 4) locally.
"""
import os, json, time, joblib, datetime
import numpy as np
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from dataclasses import dataclass, field, asdict
from typing import Optional

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False

FEATURE_NAMES = ['do', 'ph', 'temperature', 'salinity']
MODEL_PATH    = Path(__file__).parent.parent / 'models' / 'isolation_forest.joblib'
SCALER_PATH   = Path(__file__).parent.parent / 'models' / 'scaler.joblib'


@dataclass
class IFAnomalyEvent:
    sensor_id:       str
    timestamp:       str
    score:           float         # -1 (anomaly) .. 0 (normal), lower = more anomalous
    is_anomaly:      bool
    confidence_pct:  float         # 0–100
    shap_values:     dict          = field(default_factory=dict)
    top_feature:     Optional[str] = None
    raw_features:    dict          = field(default_factory=dict)

    def to_dict(self):
        return {
            'sensor_id':      self.sensor_id,
            'timestamp':      self.timestamp,
            'score':          float(self.score),
            'is_anomaly':     bool(self.is_anomaly),
            'confidence_pct': float(self.confidence_pct),
            'shap_values':    {k: float(v) for k, v in self.shap_values.items()},
            'top_feature':    self.top_feature,
            'raw_features':   {k: float(v) if v is not None else None for k, v in self.raw_features.items()},
        }


class IFDetector:
    """Isolation Forest detector with SHAP explanations."""

    def __init__(self, threshold: float = -0.05):
        self.threshold  = threshold
        self.model:  Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler]  = None
        self.explainer = None
        self._load_or_init()

    # ── Model lifecycle ────────────────────────────────────────────────
    def _load_or_init(self):
        if MODEL_PATH.exists() and SCALER_PATH.exists():
            self.model  = joblib.load(MODEL_PATH)
            self.scaler = joblib.load(SCALER_PATH)
            self._build_explainer()
        else:
            self._init_default()

    def _init_default(self):
        """Create a pre-trained model on synthetic normal baseline."""
        np.random.seed(42)
        n = 2000
        X = np.column_stack([
            np.random.normal(6.5, 0.4, n),   # DO mg/L
            np.random.normal(7.8, 0.2, n),   # pH
            np.random.normal(28.5, 1.0, n),  # Temperature °C
            np.random.normal(15.0, 1.2, n),  # Salinity ppt
        ])
        self.scaler = StandardScaler()
        X_scaled    = self.scaler.fit_transform(X)
        self.model  = IsolationForest(
            n_estimators=200, contamination=0.05,
            random_state=42, n_jobs=-1
        )
        self.model.fit(X_scaled)
        self._save()
        self._build_explainer()

    def _save(self):
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model,  MODEL_PATH)
        joblib.dump(self.scaler, SCALER_PATH)

    def _build_explainer(self):
        if SHAP_AVAILABLE and self.model is not None:
            try:
                self.explainer = shap.TreeExplainer(self.model)
            except Exception:
                self.explainer = None

    # ── Detection ──────────────────────────────────────────────────────
    def predict(self, reading: dict) -> IFAnomalyEvent:
        sensor_id = f"{reading.get('pond_id', '?')}/{reading.get('node_id', '?')}"
        ts        = reading.get('timestamp', datetime.datetime.utcnow().isoformat())

        feats = np.array([[reading.get(f, 0.0) for f in FEATURE_NAMES]])
        X_s   = self.scaler.transform(feats)

        raw_score = self.model.score_samples(X_s)[0]   # lower = more anomalous
        pred      = self.model.predict(X_s)[0]          # -1 = anomaly, 1 = normal
        is_anom   = (pred == -1) or (raw_score < self.threshold)

        # Confidence: map raw_score to 0–100 (lower score → higher anomaly confidence)
        confidence = min(100.0, max(0.0, (-raw_score / 0.15) * 100))

        # SHAP attributions
        shap_vals  = {}
        top_feat   = None
        if SHAP_AVAILABLE and self.explainer is not None:
            try:
                sv = self.explainer.shap_values(X_s)[0]
                shap_vals = {FEATURE_NAMES[i]: round(float(sv[i]), 4) for i in range(len(FEATURE_NAMES))}
                top_feat  = max(shap_vals, key=lambda k: abs(shap_vals[k]))
            except Exception:
                pass

        return IFAnomalyEvent(
            sensor_id      = sensor_id,
            timestamp      = ts,
            score          = round(float(raw_score), 5),
            is_anomaly     = is_anom,
            confidence_pct = round(confidence, 1),
            shap_values    = shap_vals,
            top_feature    = top_feat,
            raw_features   = {f: reading.get(f) for f in FEATURE_NAMES},
        )


# ── Quick CLI test ─────────────────────────────────────────────────────
if __name__ == '__main__':
    det = IFDetector()

    normal_reading = {
        'pond_id': 'pond_A', 'node_id': 'node_1',
        'do': 6.5, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
        'timestamp': datetime.datetime.utcnow().isoformat(),
    }
    anomaly_reading = {
        'pond_id': 'pond_A', 'node_id': 'node_1',
        'do': 0.5, 'ph': 9.5, 'temperature': 28.5, 'salinity': 40.0,  # injected
        'timestamp': datetime.datetime.utcnow().isoformat(),
    }

    for label, rdg in [('NORMAL', normal_reading), ('ATTACK', anomaly_reading)]:
        evt = det.predict(rdg)
        print(f'\n[{label}] score={evt.score:.4f}  anomaly={evt.is_anomaly}  conf={evt.confidence_pct}%')
        print(f'  SHAP: {evt.shap_values}  top_feature: {evt.top_feature}')
