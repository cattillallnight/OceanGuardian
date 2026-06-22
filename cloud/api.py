"""
cloud/api.py — FastAPI backend (rebuilt).
Connects MQTT → Edge → MAS Graph → WebSocket dashboard.
REST endpoints for analysis, experiments, and incident management.
"""
import os, sys, json, asyncio, datetime
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import numpy as np

# ── JSON encoder for numpy types ───────────────────────────────────────
class _NpEncoder(json.JSONEncoder):
    def default(self, o):
        if isinstance(o, np.bool_):    return bool(o)
        if isinstance(o, np.integer):  return int(o)
        if isinstance(o, np.floating): return float(o)
        if isinstance(o, np.ndarray):  return o.tolist()
        return super().default(o)

def safe(obj):
    return json.loads(json.dumps(obj, cls=_NpEncoder, default=str))

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field
from typing import Optional, List
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

# ── App init ──────────────────────────────────────────────────────────
app = FastAPI(
    title='Ocean Guardian AI',
    description='3-Agent MAS with XAI for Aquaculture IoT Security | ResFes 2026',
    version='3.0.0',
)
app.add_middleware(CORSMiddleware, allow_origins=['*'],
                   allow_methods=['*'], allow_headers=['*'])

# ── Lazy-loaded MAS graph ─────────────────────────────────────────────
_graph = None
def get_graph():
    global _graph
    if _graph is None:
        from cloud.graph import MASGraph
        _graph = MASGraph()
    return _graph

# ── In-memory state ───────────────────────────────────────────────────
recent_readings:  list = []
recent_incidents: list = []
experiment_results: dict = {}

stats = {
    'total_readings':    0,
    'total_incidents':   0,
    'attacks_detected':  0,
    'false_positives':   0,
    'normal_readings':   0,
    'avg_latency_ms':    0.0,
    't95_latency_ms':    0.0,
    'latency_list':      [],    # kept for T₉₅ calc
    'by_severity':       {'INFO': 0, 'WARNING': 0, 'CRITICAL': 0, 'ATTACK_CONFIRMED': 0},
    'by_attack':         {k: 0 for k in ('A1','A2','A3','A4','A5','NONE','UNKNOWN')},
    'agents_active':     3,    # 3-agent MAS: Sensor, Network, Orchestrator
    'sensor_anomalies':  0,    # Agent 1 triggers
    'network_alerts':    0,    # Agent 2 triggers
    'xai_reports':       0,    # Agent 3 reports with causal chain
}

# ── WebSocket manager ─────────────────────────────────────────────────
class WSManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, msg: dict):
        msg_safe = safe(msg)
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(msg_safe)
            except Exception:
                dead.append(ws)
        for d in dead:
            self.disconnect(d)

ws_manager = WSManager()


# ── Pydantic models ───────────────────────────────────────────────────
class SensorPayload(BaseModel):
    pond_id:     str
    node_id:     str
    do:          float = Field(ge=0, le=20)
    ph:          float = Field(ge=0, le=14)
    temperature: float = Field(ge=0, le=50)
    salinity:    float = Field(ge=0, le=100)
    seq:         Optional[int]  = 0
    timestamp:   Optional[str]  = None
    hmac:        Optional[str]  = 'aabbccdd11223344'
    attack_mode: Optional[str]  = 'none'
    mac:         Optional[str]  = None

class AttackRequest(BaseModel):
    attack_type: str
    pond_id:     str  = 'pond_A'
    steps:       int  = Field(default=5, ge=1, le=20)

class ExperimentRequest(BaseModel):
    reps:       int  = Field(default=5, ge=1, le=20)
    conditions: List[str] = ['C1', 'C2', 'C3', 'C4']
    attacks:    List[str] = ['A1', 'A2', 'A3', 'A4', 'A5']


# ── Core processing ───────────────────────────────────────────────────
async def _process(payload: dict) -> dict:
    graph = get_graph()
    raw   = await graph.run_async(payload)
    state = safe(raw)

    inc = state.get('incident') or {}
    sev = inc.get('severity', 'INFO')

    # Update stats
    stats['total_readings'] += 1
    stats['by_severity'][sev] = stats['by_severity'].get(sev, 0) + 1
    cat = inc.get('attack_category', 'NONE')
    stats['by_attack'][cat] = stats['by_attack'].get(cat, 0) + 1

    if sev != 'INFO':
        stats['total_incidents'] += 1
    if sev in ('CRITICAL', 'ATTACK_CONFIRMED'):
        stats['attacks_detected'] += 1
    else:
        stats['normal_readings'] += 1

    lat = float(state.get('pipeline_ms') or 0)
    stats['latency_list'].append(lat)
    if len(stats['latency_list']) > 200:
        stats['latency_list'].pop(0)
    n = stats['total_readings']
    stats['avg_latency_ms'] = round(sum(stats['latency_list'][-100:]) / min(100, n), 1)
    if len(stats['latency_list']) >= 5:
        import numpy as np
        stats['t95_latency_ms'] = round(float(np.percentile(stats['latency_list'], 95)), 1)

    # Track per-agent stats (3-agent MAS)
    sen_ev = state.get('sensor_event') or {}
    net_ev = state.get('network_event') or {}
    if sen_ev.get('is_anomaly'):
        stats['sensor_anomalies'] = stats.get('sensor_anomalies', 0) + 1
    if net_ev.get('is_anomaly'):
        stats['network_alerts'] = stats.get('network_alerts', 0) + 1
    if inc.get('causal_chain'):
        stats['xai_reports'] = stats.get('xai_reports', 0) + 1

    # Store for dashboard
    rec = {**payload, 'severity': sev, 'latency_ms': lat,
           'attack_category': cat, 'ts': datetime.datetime.utcnow().isoformat()}
    recent_readings.append(rec)
    if len(recent_readings) > 300:
        recent_readings.pop(0)

    if inc.get('incident_id'):
        recent_incidents.insert(0, {**inc, 'sensor_id': state.get('edge_result', {}).get('sensor_id', '')})
        if len(recent_incidents) > 100:
            recent_incidents.pop()

    # Broadcast to WebSocket dashboard
    broadcast_msg = {
        'type':          'live_update',
        'reading':       rec,
        'incident':      inc if sev != 'INFO' else None,
        'sensor_event':  sen_ev,
        'network_event': net_ev,
        'stats':         {k: v for k, v in stats.items() if k != 'latency_list'},
        'edge':          state.get('edge_result', {}),
    }
    try:
        await ws_manager.broadcast(broadcast_msg)
    except Exception:
        pass

    return state


# ── Static / HTML ─────────────────────────────────────────────────────
DASHBOARD = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'dashboard'))

@app.get('/', response_class=HTMLResponse)
async def root():
    idx = os.path.join(DASHBOARD, 'index.html')
    return FileResponse(idx) if os.path.exists(idx) else HTMLResponse(
        '<h1>Ocean Guardian AI</h1><a href="/docs">API Docs</a>')

# Mount static assets BEFORE other routes
if os.path.isdir(DASHBOARD):
    css_d = os.path.join(DASHBOARD, 'css')
    js_d  = os.path.join(DASHBOARD, 'js')
    if os.path.isdir(css_d): app.mount('/css', StaticFiles(directory=css_d), name='css')
    if os.path.isdir(js_d):  app.mount('/js',  StaticFiles(directory=js_d),  name='js')


# ── REST API ──────────────────────────────────────────────────────────
@app.get('/health')
async def health():
    return {
        'status': 'ok', 'version': '3.0.0',
        'agents': 3,
        'agents_detail': [
            'SensorDataIntegrityAgent (IF + LSTM + HMAC)',
            'NetworkSecurityAgent (Suricata 7.0)',
            'OrchestratorResponseAgent (Gemini 2.0 Flash + CoT + XAI)',
        ],
        'xai_layers': 4,
        'timestamp': datetime.datetime.utcnow().isoformat(),
        'gemini_mode': os.getenv('GEMINI_MODE', 'mock'),
    }

@app.get('/stats')
async def get_stats():
    return {k: v for k, v in stats.items() if k != 'latency_list'}

@app.get('/incidents')
async def get_incidents(limit: int = 30):
    return {'incidents': recent_incidents[:limit], 'total': len(recent_incidents)}

@app.get('/readings')
async def get_readings(limit: int = 60):
    return {'readings': recent_readings[-limit:], 'total': len(recent_readings)}

@app.get('/experiment/results')
async def get_experiment_results():
    return experiment_results or {'status': 'no experiment run yet'}

@app.post('/analyse')
async def analyse(payload: SensorPayload):
    """Analyse a single sensor reading through the 3-agent MAS pipeline (XAI output)."""
    data = payload.model_dump()
    data.setdefault('timestamp', datetime.datetime.utcnow().isoformat())
    state = await _process(data)
    inc   = state.get('incident') or {}
    return safe({
        # Core
        'incident_id':    inc.get('incident_id'),
        'severity':       inc.get('severity', 'INFO'),
        'attack_category': inc.get('attack_category', 'NONE'),
        'confidence_pct': inc.get('confidence_pct', 0.0),
        'latency_ms':     state.get('pipeline_ms', 0.0),
        'evidence_streams': inc.get('evidence_streams', 0),
        'summary':        inc.get('summary', ''),
        'recommendation': inc.get('recommendation', ''),
        # XAI Layer 1 — Feature evidence
        'sensor_evidence':  inc.get('sensor_evidence', {}),
        'shap_summary':     inc.get('shap_summary', {}),
        'lstm_error':       inc.get('lstm_error'),
        'top_feature':      inc.get('top_feature'),
        # XAI Layer 2 — Rule evidence
        'network_evidence': inc.get('network_evidence', {}),
        'rule_triggered':   inc.get('rule_triggered'),
        'hmac_valid':       inc.get('hmac_valid', True),
        # XAI Layer 3 — Causal chain
        'cot_reasoning':    inc.get('cot_reasoning', ''),
        'causal_chain':     inc.get('causal_chain', ''),
        # Agents
        'sensor_agent':     state.get('sensor_event', {}),
        'network_agent':    state.get('network_event', {}),
        'edge_result':    state.get('edge_result', {}),
    })

@app.post('/inject-attack')
async def inject_attack(req: AttackRequest):
    """Inject a simulated attack through the MAS pipeline (for demo/testing)."""
    from experiment.controller import _make_attack, _make_normal
    ts = datetime.datetime.utcnow().isoformat()
    results = []

    for step in range(req.steps):
        if req.attack_type == 'NORMAL':
            payload = _make_normal(pond=req.pond_id, seq=step)
        else:
            payload = _make_attack(req.attack_type, step=step, pond=req.pond_id)
        state = await _process(payload)
        inc   = state.get('incident') or {}
        results.append(safe({
            'step':           step,
            'severity':       inc.get('severity', 'INFO'),
            'attack_category': inc.get('attack_category', 'NONE'),
            'confidence_pct': inc.get('confidence_pct', 0.0),
            'latency_ms':     state.get('pipeline_ms', 0.0),
            'edge_anomaly':   state.get('edge_result', {}).get('edge_anomaly', False),
        }))
        await asyncio.sleep(0.1)

    return {'attack_type': req.attack_type, 'steps': req.steps, 'results': results}

@app.post('/simulate-normal')
async def simulate_normal(count: int = 12):
    """Generate normal sensor readings through MAS."""
    from experiment.controller import _make_normal
    results = []
    for i in range(count):
        payload = _make_normal(pond=['pond_A','pond_B','pond_C'][i % 3],
                               node=['node_1','node_2','node_3','node_4'][i % 4],
                               seq=i)
        state = await _process(payload)
        inc   = state.get('incident') or {}
        results.append({'severity': inc.get('severity', 'INFO'),
                        'latency_ms': state.get('pipeline_ms', 0.0)})
        await asyncio.sleep(0.05)
    return {'count': count, 'results': results,
            'stats': {k: v for k, v in stats.items() if k != 'latency_list'}}

@app.post('/experiment/run')
async def run_experiment(req: ExperimentRequest):
    """
    Run the controlled experiment (4 baselines × 5 attacks × N reps).
    Returns full metrics report including DR, FPR, F1, T₉₅, t-test, Cohen's d.
    Warning: this takes several minutes with reps=5 and all conditions.
    """
    from experiment.controller import ExperimentController
    graph = get_graph() if 'C4' in req.conditions else None
    ctrl  = ExperimentController(graph=graph)
    report = await ctrl.run_experiment(
        attack_cats = req.attacks,
        conditions  = req.conditions,
        reps        = req.reps,
    )
    csv_path = ctrl.export_csv()
    report['csv_export'] = str(csv_path)

    global experiment_results
    experiment_results = safe(report)

    await ws_manager.broadcast({'type': 'experiment_complete', 'report': safe(report)})
    return safe(report)


# ── WebSocket ─────────────────────────────────────────────────────────
@app.websocket('/ws')
async def ws_endpoint(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        # Send current state on connect
        await ws.send_json(safe({
            'type': 'init',
            'stats':              {k: v for k, v in stats.items() if k != 'latency_list'},
            'recent_incidents':   recent_incidents[:15],
            'recent_readings':    recent_readings[-30:],
            'experiment_results': experiment_results,
        }))
        while True:
            data = await ws.receive_text()
            msg  = json.loads(data)
            if msg.get('type') == 'ping':
                await ws.send_json({'type': 'pong',
                                    'ts': datetime.datetime.utcnow().isoformat()})
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
    except Exception:
        ws_manager.disconnect(ws)
