"""
config.py — Centralized configuration for Ocean Guardian AI.
All thresholds, parameters, and paths defined here.
"""
import os
from dotenv import load_dotenv
from pathlib import Path

ROOT = Path(__file__).parent
load_dotenv(ROOT / '.env')

# ── Paths ──────────────────────────────────────────────────────────────
MODEL_DIR   = ROOT / 'edge' / 'models'
LOG_DIR     = ROOT / 'logs'
DATA_DIR    = ROOT / 'data'
RESULTS_DIR = ROOT / 'data' / 'results'

for d in (MODEL_DIR, LOG_DIR, DATA_DIR, RESULTS_DIR):
    d.mkdir(parents=True, exist_ok=True)

# ── API / Server ───────────────────────────────────────────────────────
API_HOST = os.getenv('API_HOST', '0.0.0.0')
API_PORT = int(os.getenv('API_PORT', '8001'))

# ── MQTT ───────────────────────────────────────────────────────────────
MQTT_HOST   = os.getenv('MQTT_HOST', 'localhost')
MQTT_PORT   = int(os.getenv('MQTT_PORT', '1883'))
MQTT_TOPIC  = 'aqua/pond/+/sensor/#'
HMAC_SECRET = b'ocean_guardian_secret_2026'

# ── Sensor baselines (aquaculture normal ranges) ───────────────────────
SENSOR_BASELINES = {
    'do':          {'mean': 6.5,  'std': 0.35, 'min': 4.0,  'max': 9.0},
    'ph':          {'mean': 7.8,  'std': 0.18, 'min': 6.5,  'max': 9.0},
    'temperature': {'mean': 28.5, 'std': 0.9,  'min': 20.0, 'max': 35.0},
    'salinity':    {'mean': 15.0, 'std': 1.1,  'min': 5.0,  'max': 35.0},
}
FEATURE_NAMES = ['do', 'ph', 'temperature', 'salinity']
PONDS  = ['pond_A', 'pond_B', 'pond_C']
NODES  = ['node_1', 'node_2', 'node_3', 'node_4']

# ── Detection thresholds ───────────────────────────────────────────────
ZSCORE_THRESHOLD       = float(os.getenv('ZSCORE_THRESHOLD', '3.0'))
IF_CONTAMINATION       = 0.05          # expected anomaly fraction
IF_THRESHOLD           = -0.05         # score_samples below this = anomaly
LSTM_THRESHOLD         = float(os.getenv('LSTM_THRESHOLD', '0.08'))
LSTM_WINDOW_SIZE       = 30            # timesteps per window
REPLAY_MAX_AGE_SEC     = 3600          # max tolerated timestamp staleness

# ── Suricata MQTT rule SIDs ────────────────────────────────────────────
SURICATA_RULES = {
    9001: 'ET MQTT AUTH credential mismatch — HMAC-SHA256 verification failure',
    9002: 'ET MQTT REPLAY duplicate sequence number or stale timestamp',
    9003: 'ET MQTT DEVICE unknown MAC address subscribing all topics',
    9004: 'ET MQTT PUBLISH unauthorized topic from un-whitelisted device',
    9005: 'ET MQTT CALIBRATION gradual drift accumulation exceeds threshold',
}
DEVICE_WHITELIST_MAC = {
    '18:fe:34:aa:bb:c1', '18:fe:34:aa:bb:c2', '18:fe:34:aa:bb:c3',
    '18:fe:34:aa:bb:c4', '18:fe:34:aa:bb:c5', '18:fe:34:aa:bb:c6',
    '18:fe:34:aa:bb:c7', '18:fe:34:aa:bb:c8', '18:fe:34:aa:bb:c9',
    '18:fe:34:aa:bb:ca', '18:fe:34:aa:bb:cb', '18:fe:34:aa:bb:cc',
}

# ── Gemini / AI ────────────────────────────────────────────────────────
GEMINI_API_KEY = os.getenv('GEMINI_API_KEY', '')
GEMINI_MODEL   = os.getenv('GEMINI_MODEL', 'gemini-2.0-flash')
GEMINI_MODE    = os.getenv('GEMINI_MODE', 'mock')  # 'mock' | 'live'
FAISS_DIM      = 128                   # embedding dimension for FAISS

# ── Experiment design ──────────────────────────────────────────────────
ATTACK_CATEGORIES = ['A1', 'A2', 'A3', 'A4', 'A5']
BASELINES = {
    'C1': 'ZScore_only',
    'C2': 'Suricata_only',
    'C3': 'LSTM_only',
    'C4': 'Full_MAS',
}
N_REPS   = 5                           # replications per cell (5×5×4 = 100)
ALPHA    = 0.05                        # family-wise significance level
BONFERRONI_ALPHA = ALPHA / (len(BASELINES) - 1)  # per-comparison α = 0.0167

# ── Severity levels ────────────────────────────────────────────────────
SEVERITY_LEVELS = ['INFO', 'WARNING', 'CRITICAL', 'ATTACK_CONFIRMED']
SEVERITY_ORDER  = {s: i for i, s in enumerate(SEVERITY_LEVELS)}
