"""
edge/detection/edge_pipeline.py
Unified edge-layer detection coordinator.
Wraps IF, LSTM, Suricata, HMAC verifier into a single pipeline call.
Returns a structured EdgeResult with per-method outputs + Z-score baseline.
"""
import sys, os, datetime, hmac as hmac_lib, hashlib, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

import numpy as np
from dataclasses import dataclass, field
from typing import Optional
from config import (HMAC_SECRET, FEATURE_NAMES, SENSOR_BASELINES,
                    REPLAY_MAX_AGE_SEC, ZSCORE_THRESHOLD)

# Lazy imports to avoid heavy startup time
_if_detector   = None
_lstm_detector = None
_suricata      = None


def _get_if():
    global _if_detector
    if _if_detector is None:
        from edge.detection.isolation_forest import IFDetector
        _if_detector = IFDetector()
    return _if_detector


def _get_lstm():
    global _lstm_detector
    if _lstm_detector is None:
        from edge.detection.lstm_detector import LSTMAutoencoder
        _lstm_detector = LSTMAutoencoder()
    return _lstm_detector


def _get_suricata():
    global _suricata
    if _suricata is None:
        from edge.detection.suricata_parser import SuricataParser
        _suricata = SuricataParser()
    return _suricata


# ── HMAC verification ─────────────────────────────────────────────────
def verify_hmac(payload: dict) -> bool:
    client_hmac = payload.get('hmac', '')
    if not client_hmac:
        return False
    clean = {k: v for k, v in payload.items() if k not in ('hmac',)}
    expected = hmac_lib.new(
        HMAC_SECRET,
        json.dumps(clean, sort_keys=True).encode(),
        hashlib.sha256
    ).hexdigest()[:16]
    return hmac_lib.compare_digest(str(client_hmac), expected)


# ── Z-score baseline (C1) ─────────────────────────────────────────────
class ZScoreDetector:
    """Single-point Z-score detector — baseline C1 in the experiment."""

    def predict(self, payload: dict) -> dict:
        flags = {}
        total_z = 0.0
        for feat in FEATURE_NAMES:
            val = payload.get(feat)
            if val is None:
                continue
            cfg = SENSOR_BASELINES[feat]
            z   = abs((val - cfg['mean']) / cfg['std'])
            flags[feat] = {'z': round(float(z), 3), 'flagged': z > ZSCORE_THRESHOLD}
            total_z += z
        max_z   = max((f['z'] for f in flags.values()), default=0.0)
        is_anom = any(f['flagged'] for f in flags.values())
        return {
            'method':       'ZScore',
            'is_anomaly':   bool(is_anom),
            'max_z':        round(float(max_z), 3),
            'per_feature':  flags,
            'confidence_pct': min(100.0, float(max_z / ZSCORE_THRESHOLD * 50)),
        }


_zscore = ZScoreDetector()


# ── Output dataclass ──────────────────────────────────────────────────
@dataclass
class EdgeResult:
    """Complete edge-layer detection result."""
    timestamp:      str
    sensor_id:      str
    raw_payload:    dict

    # Per-method results
    zscore:         dict = field(default_factory=dict)
    isolation_forest: dict = field(default_factory=dict)
    lstm:           dict = field(default_factory=dict)
    suricata:       dict = field(default_factory=dict)
    hmac_valid:     bool = True

    # Aggregated edge decision
    edge_anomaly:   bool = False
    edge_confidence: float = 0.0
    edge_method:    str = 'none'   # which detector triggered

    def to_dict(self) -> dict:
        return {
            'timestamp':       self.timestamp,
            'sensor_id':       self.sensor_id,
            'hmac_valid':      bool(self.hmac_valid),
            'zscore':          self.zscore,
            'isolation_forest': self.isolation_forest,
            'lstm':            self.lstm,
            'suricata':        self.suricata,
            'edge_anomaly':    bool(self.edge_anomaly),
            'edge_confidence': float(self.edge_confidence),
            'edge_method':     self.edge_method,
        }


# ── Main pipeline ─────────────────────────────────────────────────────
class EdgePipeline:
    """
    Unified edge detection pipeline — runs all 3 ML methods in sequence.
    In the real deployment this runs on Raspberry Pi 4 locally.
    """

    def run(self, payload: dict, src_ip: str = '192.168.1.X') -> EdgeResult:
        ts        = payload.get('timestamp', datetime.datetime.utcnow().isoformat())
        sensor_id = f"{payload.get('pond_id','?')}/{payload.get('node_id','?')}"

        result = EdgeResult(
            timestamp  = ts,
            sensor_id  = sensor_id,
            raw_payload = {k: v for k, v in payload.items() if k != 'hmac'},
        )

        # 1. HMAC verification
        result.hmac_valid = verify_hmac(payload)

        # 2. Z-score baseline
        result.zscore = _zscore.predict(payload)

        # 3. Isolation Forest + SHAP
        try:
            if_evt = _get_if().predict(payload)
            result.isolation_forest = if_evt.to_dict()
        except Exception as e:
            result.isolation_forest = {'error': str(e), 'is_anomaly': False}

        # 4. LSTM Autoencoder + Attention
        try:
            lstm_evt = _get_lstm().predict(payload)
            result.lstm = lstm_evt.to_dict() if lstm_evt else \
                          {'is_anomaly': False, 'status': 'warming_up'}
        except Exception as e:
            result.lstm = {'error': str(e), 'is_anomaly': False}

        # 5. Suricata rule matching
        try:
            suri_evt = _get_suricata().analyse(payload, src_ip)
            result.suricata = suri_evt.to_dict() if suri_evt else \
                              {'is_anomaly': False, 'status': 'no_alert'}
        except Exception as e:
            result.suricata = {'error': str(e), 'is_anomaly': False}

        # 6. Edge-layer aggregated decision
        anomaly_votes = []
        confidences   = []

        if not result.hmac_valid:
            anomaly_votes.append('hmac')
            confidences.append(95.0)

        if result.isolation_forest.get('is_anomaly'):
            anomaly_votes.append('isolation_forest')
            confidences.append(result.isolation_forest.get('confidence_pct', 0.0))

        if result.lstm.get('is_anomaly'):
            anomaly_votes.append('lstm')
            confidences.append(result.lstm.get('confidence_pct', 0.0))

        if result.suricata.get('severity') in ('HIGH', 'CRITICAL'):
            anomaly_votes.append('suricata')
            confidences.append(90.0)

        result.edge_anomaly   = len(anomaly_votes) > 0
        result.edge_confidence = float(max(confidences)) if confidences else 0.0
        result.edge_method    = '+'.join(anomaly_votes) if anomaly_votes else 'none'

        return result
