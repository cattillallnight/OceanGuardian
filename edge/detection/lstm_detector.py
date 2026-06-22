"""
edge/detection/lstm_detector.py
TFLite LSTM Autoencoder for temporal anomaly detection.
Detects gradual drifts invisible to single-point checks (drift, poisoning).
"""
import os, datetime, json
import numpy as np
from collections import deque
from dataclasses import dataclass, asdict, field
from typing import Optional, List

# Try TensorFlow / TFLite — gracefully degrade to numpy mock if unavailable
try:
    import tensorflow as tf
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False

FEATURE_NAMES = ['do', 'ph', 'temperature', 'salinity']
WINDOW_SIZE   = 30   # 30-step sliding window (30 × 5s = 2.5 min in demo)
THRESHOLD_KEY = 'LSTM_THRESHOLD'


@dataclass
class LSTMAnomalyEvent:
    sensor_id:       str
    timestamp:       str
    reconstruction_error: float
    threshold:       float
    is_anomaly:      bool
    confidence_pct:  float
    attention_weights: List[float]  = field(default_factory=list)
    anomaly_window:  Optional[str]  = None   # "t-8min to t-5min"
    raw_features:    dict           = field(default_factory=dict)

    def to_dict(self):
        return {
            'sensor_id':             self.sensor_id,
            'timestamp':             self.timestamp,
            'reconstruction_error':  float(self.reconstruction_error),
            'threshold':             float(self.threshold),
            'is_anomaly':            bool(self.is_anomaly),
            'confidence_pct':        float(self.confidence_pct),
            'attention_weights':     [float(a) for a in self.attention_weights],
            'anomaly_window':        self.anomaly_window,
            'raw_features':          {k: float(v) if v is not None else None for k, v in self.raw_features.items()},
        }


class LSTMAutoencoder:
    """
    LSTM Autoencoder with Bahdanau-style attention for temporal drift detection.
    Falls back to statistical reconstruction if TF not available.
    """

    def __init__(self, threshold: float = None):
        self.threshold   = threshold or float(os.getenv(THRESHOLD_KEY, '0.05'))
        self.window_size = WINDOW_SIZE
        self.history:    dict[str, deque] = {}  # per-sensor sliding windows
        self.baselines:  dict[str, dict]  = {}  # rolling mean/std per sensor
        self.model       = None
        self._build_model()

    def _build_model(self):
        """Build a small LSTM autoencoder in Keras (TF) or use numpy fallback."""
        if not TF_AVAILABLE:
            return

        try:
            n_feat = len(FEATURE_NAMES)
            inputs = tf.keras.Input(shape=(self.window_size, n_feat))

            # Encoder
            _, h, c = tf.keras.layers.LSTM(32, return_state=True)(inputs)
            latent   = tf.keras.layers.Dense(16, activation='relu')(h)

            # Decoder (repeat vector → LSTM)
            repeated = tf.keras.layers.RepeatVector(self.window_size)(latent)
            decoded  = tf.keras.layers.LSTM(32, return_sequences=True)(repeated)
            output   = tf.keras.layers.TimeDistributed(tf.keras.layers.Dense(n_feat))(decoded)

            self.model = tf.keras.Model(inputs, output)
            self.model.compile(optimizer='adam', loss='mse')

            # Quick synthetic training (normal data only) so model is usable immediately
            self._pretrain()
        except Exception as e:
            print(f'[LSTM] Model build failed, using statistical fallback: {e}')
            self.model = None

    def _pretrain(self):
        """Pre-train on 200 synthetic normal windows."""
        if self.model is None:
            return
        try:
            np.random.seed(42)
            n = 200
            X = np.random.normal(
                loc=[6.5, 7.8, 28.5, 15.0],
                scale=[0.3, 0.15, 0.8, 1.0],
                size=(n, self.window_size, len(FEATURE_NAMES))
            ).astype(np.float32)
            self.model.fit(X, X, epochs=5, batch_size=32, verbose=0)
        except Exception:
            pass

    # ── Sliding window management ──────────────────────────────────────
    def _update_window(self, sensor_key: str, reading: dict) -> Optional[np.ndarray]:
        if sensor_key not in self.history:
            self.history[sensor_key]  = deque(maxlen=self.window_size)
            self.baselines[sensor_key] = {'sum': np.zeros(len(FEATURE_NAMES)),
                                           'sum2': np.zeros(len(FEATURE_NAMES)),
                                           'n': 0}
        vec = np.array([reading.get(f, 0.0) for f in FEATURE_NAMES], dtype=np.float32)
        self.history[sensor_key].append(vec)

        # Update rolling statistics
        bl = self.baselines[sensor_key]
        bl['sum']  += vec
        bl['sum2'] += vec ** 2
        bl['n']    += 1

        if len(self.history[sensor_key]) < self.window_size:
            return None  # Not enough history yet

        return np.array(list(self.history[sensor_key]), dtype=np.float32)  # (W, F)

    def _normalise(self, sensor_key: str, window: np.ndarray) -> np.ndarray:
        bl   = self.baselines[sensor_key]
        n    = max(bl['n'], 1)
        mean = bl['sum'] / n
        var  = np.maximum(bl['sum2'] / n - mean ** 2, 1e-6)
        return (window - mean) / np.sqrt(var)

    # ── Reconstruction error ───────────────────────────────────────────
    def _compute_error_tf(self, window_norm: np.ndarray) -> tuple[float, list]:
        X = window_norm[np.newaxis]  # (1, W, F)
        pred = self.model.predict(X, verbose=0)[0]  # (W, F)
        errors = np.mean((window_norm - pred) ** 2, axis=1)  # per timestep

        # Simple attention: softmax of per-timestep errors
        exp_e = np.exp(errors - errors.max())
        attention = (exp_e / exp_e.sum()).tolist()
        return float(np.mean(errors)), attention

    def _compute_error_stat(self, window: np.ndarray, sensor_key: str) -> tuple[float, list]:
        """Statistical fallback: rolling z-score reconstruction error."""
        bl   = self.baselines[sensor_key]
        n    = max(bl['n'], 1)
        mean = bl['sum'] / n
        var  = np.maximum(bl['sum2'] / n - mean ** 2, 1e-6)
        std  = np.sqrt(var)

        # MSE relative to baseline
        errors = np.mean(((window - mean) / std) ** 2, axis=1)
        exp_e  = np.exp(errors - errors.max())
        attention = (exp_e / exp_e.sum()).tolist()
        return float(np.mean(errors[-5:])), attention  # focus on recent steps

    # ── Public API ─────────────────────────────────────────────────────
    def predict(self, reading: dict) -> Optional[LSTMAnomalyEvent]:
        sensor_key = f"{reading.get('pond_id', '?')}/{reading.get('node_id', '?')}"
        ts         = reading.get('timestamp', datetime.datetime.utcnow().isoformat())

        window = self._update_window(sensor_key, reading)
        if window is None:
            return None  # still warming up

        window_norm = self._normalise(sensor_key, window)

        if self.model is not None and TF_AVAILABLE:
            error, attention = self._compute_error_tf(window_norm)
        else:
            error, attention = self._compute_error_stat(window, sensor_key)

        is_anom    = error > self.threshold
        confidence = min(100.0, max(0.0, (error / (self.threshold * 3)) * 100))

        # Identify peak attention window (top 5 timesteps → "t-N to t-M")
        top_indices = sorted(range(len(attention)), key=lambda i: attention[i], reverse=True)[:5]
        top_indices = sorted(top_indices)
        t_start = (self.window_size - top_indices[-1]) * 5   # seconds ago
        t_end   = (self.window_size - top_indices[0])  * 5
        anomaly_window = f't-{t_start}s to t-{t_end}s ago'

        return LSTMAnomalyEvent(
            sensor_id            = sensor_key,
            timestamp            = ts,
            reconstruction_error = round(error, 6),
            threshold            = self.threshold,
            is_anomaly           = is_anom,
            confidence_pct       = round(confidence, 1),
            attention_weights    = [round(a, 4) for a in attention],
            anomaly_window       = anomaly_window,
            raw_features         = {f: reading.get(f) for f in FEATURE_NAMES},
        )


# ── Quick CLI test ─────────────────────────────────────────────────────
if __name__ == '__main__':
    import time
    det = LSTMAutoencoder()
    print(f'[LSTM] TF available: {TF_AVAILABLE}  |  Threshold: {det.threshold}')

    # Warm up with 30 normal readings
    for i in range(WINDOW_SIZE):
        rdg = {'pond_id': 'pond_A', 'node_id': 'node_1',
               'do': 6.5 + np.random.normal(0, 0.1),
               'ph': 7.8 + np.random.normal(0, 0.05),
               'temperature': 28.5, 'salinity': 15.0,
               'timestamp': datetime.datetime.utcnow().isoformat()}
        det.predict(rdg)

    # Now inject drift
    print('\n--- Injecting gradual pH drift ---')
    for i in range(10):
        rdg = {'pond_id': 'pond_A', 'node_id': 'node_1',
               'do': 6.5, 'ph': 7.8 + 0.1 * i,    # drift!
               'temperature': 28.5, 'salinity': 15.0,
               'timestamp': datetime.datetime.utcnow().isoformat()}
        evt = det.predict(rdg)
        if evt:
            print(f'  step {i:2d}  pH={rdg["ph"]:.1f}  err={evt.reconstruction_error:.5f}  anomaly={evt.is_anomaly}  conf={evt.confidence_pct}%')
