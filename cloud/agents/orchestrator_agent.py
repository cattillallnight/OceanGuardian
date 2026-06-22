"""
cloud/agents/orchestrator_agent.py
Gemini 2.0 Flash Orchestrator with Chain-of-Thought reasoning.
Synthesises evidence from 3 agents → IncidentReport with XAI narrative.
"""
import os, json, datetime
from dataclasses import dataclass, field, asdict
from typing import Optional
from dotenv import load_dotenv

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), '..', '..', '.env'))

GEMINI_MODE  = os.getenv('GEMINI_MODE', 'mock')
GEMINI_KEY   = os.getenv('GEMINI_API_KEY', '')
GEMINI_MODEL = os.getenv('GEMINI_MODEL', 'gemini-2.0-flash')

try:
    import google.generativeai as genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False


# ── Data classes ──────────────────────────────────────────────────────
@dataclass
class IncidentReport:
    incident_id:     str
    timestamp:       str
    severity:        str          # INFO / WARNING / CRITICAL / ATTACK_CONFIRMED
    confidence_pct:  float
    summary:         str
    evidence_list:   list
    cot_reasoning:   str          # Chain-of-Thought trace
    shap_summary:    dict
    attention_window: Optional[str]
    recommendation:  str
    audit_hash:      str          # SHA-256 of report content
    attack_category: Optional[str] = None

    def to_dict(self):
        return asdict(self)


# ── CoT prompt template ───────────────────────────────────────────────
COT_TEMPLATE = """You are an IoT cybersecurity orchestrator for an aquaculture monitoring system.
Analyse the following evidence from three detection agents and produce a structured incident report.

=== EVIDENCE ===
{evidence_json}

=== INSTRUCTIONS ===
Respond ONLY with a valid JSON object with these exact keys:
{{
  "severity": "<INFO|WARNING|CRITICAL|ATTACK_CONFIRMED>",
  "confidence_pct": <0-100>,
  "summary": "<one-sentence summary of the incident>",
  "cot_reasoning": "<structured chain-of-thought: 1) Evidence enumeration 2) Cross-domain correlation 3) Severity justification 4) Recommended action>",
  "recommendation": "<specific actionable instruction for the farm operator>",
  "attack_category": "<A1|A2|A3|A4|A5|UNKNOWN|NONE>"
}}

Rules:
- ATTACK_CONFIRMED: ≥2 independent evidence streams converge on same threat
- CRITICAL: high-confidence single-stream anomaly with economic impact
- WARNING: anomaly detected but low confidence or single source
- INFO: normal operation, no action required
- recommendation must be actionable by a non-expert aquaculture operator
"""


class OrchestratorAgent:
    def __init__(self):
        self._setup_gemini()

    def _setup_gemini(self):
        self.genai_model = None
        if GEMINI_MODE == 'live' and GENAI_AVAILABLE and GEMINI_KEY:
            genai.configure(api_key=GEMINI_KEY)
            self.genai_model = genai.GenerativeModel(GEMINI_MODEL,
                generation_config={'response_mime_type': 'application/json'})

    # ── Evidence formatting ────────────────────────────────────────────
    def _format_evidence(self, if_event, lstm_event, suricata_event) -> dict:
        ev = {'sources': []}

        if if_event:
            ev['sources'].append({
                'agent': 'SensorDataAgent',
                'detector': 'IsolationForest',
                'is_anomaly': if_event.get('is_anomaly'),
                'score': if_event.get('score'),
                'confidence_pct': if_event.get('confidence_pct'),
                'shap_values': if_event.get('shap_values', {}),
                'top_feature': if_event.get('top_feature'),
                'raw_features': if_event.get('raw_features', {}),
            })

        if lstm_event:
            ev['sources'].append({
                'agent': 'SensorDataAgent',
                'detector': 'LSTMAutoencoder',
                'is_anomaly': lstm_event.get('is_anomaly'),
                'reconstruction_error': lstm_event.get('reconstruction_error'),
                'confidence_pct': lstm_event.get('confidence_pct'),
                'anomaly_window': lstm_event.get('anomaly_window'),
            })

        if suricata_event:
            ev['sources'].append({
                'agent': 'NetworkTrafficAgent',
                'detector': 'Suricata7',
                'severity': suricata_event.get('severity'),
                'rule_sid': suricata_event.get('rule_sid'),
                'rule_msg': suricata_event.get('rule_msg'),
                'hmac_valid': suricata_event.get('hmac_valid'),
                'abuse_score': suricata_event.get('abuse_score'),
                'evidence': suricata_event.get('evidence', {}),
            })

        # Count active anomaly streams
        ev['active_anomaly_streams'] = sum([
            1 for s in ev['sources'] if s.get('is_anomaly') or s.get('severity') in ('HIGH', 'CRITICAL')
        ])
        return ev

    # ── Gemini live call ───────────────────────────────────────────────
    def _call_gemini(self, evidence: dict) -> dict:
        prompt = COT_TEMPLATE.format(evidence_json=json.dumps(evidence, indent=2))
        resp   = self.genai_model.generate_content(prompt)
        return json.loads(resp.text)

    # ── Mock response (no API key needed) ─────────────────────────────
    def _mock_reasoning(self, evidence: dict) -> dict:
        sources      = evidence.get('sources', [])
        active_streams = evidence.get('active_anomaly_streams', 0)
        anoms = [s for s in sources if s.get('is_anomaly') or s.get('severity') in ('HIGH', 'CRITICAL')]

        # Determine severity
        if active_streams >= 2:
            severity = 'ATTACK_CONFIRMED'
            confidence = 91.0
        elif active_streams == 1:
            sev_src = anoms[0] if anoms else {}
            if sev_src.get('severity') == 'CRITICAL' or sev_src.get('confidence_pct', 0) > 70:
                severity = 'CRITICAL'
                confidence = 78.0
            else:
                severity = 'WARNING'
                confidence = 55.0
        else:
            severity = 'INFO'
            confidence = 10.0

        # Identify attack type from evidence
        attack_cat = 'NONE'
        for s in sources:
            sid = s.get('rule_sid')
            ev  = s.get('evidence', {})
            if sid == 9001 or not s.get('hmac_valid', True):
                attack_cat = 'A1'
            elif sid == 9002 or ev.get('duplicate_seq'):
                attack_cat = 'A2'
            elif s.get('top_feature') == 'ph' and s.get('is_anomaly'):
                attack_cat = 'A3'
            elif sid in (9003, 9004) or ev.get('unknown_node'):
                attack_cat = 'A4'

        top_feat = next((s.get('top_feature') for s in sources if s.get('top_feature')), None)
        attn_win = next((s.get('anomaly_window') for s in sources if s.get('anomaly_window')), None)
        shap_summ = next((s.get('shap_values', {}) for s in sources if s.get('shap_values')), {})

        recs = {
            'ATTACK_CONFIRMED': 'IMMEDIATE ACTION: Isolate affected sensor node via Firebase RTDB. '
                                'Check physical hardware for tampering. '
                                'Review audit log. Contact technical support.',
            'CRITICAL':  'Alert farm operator. Verify physical sensor readings manually. '
                         'Do NOT act on automated readings until verified.',
            'WARNING':   'Monitor closely for next 10 minutes. If pattern persists, '
                         'schedule sensor calibration check.',
            'INFO':      'No action required. System operating within normal parameters.',
        }

        summaries = {
            'ATTACK_CONFIRMED': f'Multi-stream anomaly confirmed ({active_streams} independent evidence streams): {attack_cat} attack detected.',
            'CRITICAL':  f'High-confidence anomaly detected by {len(anoms)} detection method(s). Immediate review required.',
            'WARNING':   f'Anomaly signal detected. Confidence insufficient for automated response.',
            'INFO':      'System operating normally. All sensor streams within expected parameters.',
        }

        cot = (
            f'1) EVIDENCE ENUMERATION: {len(sources)} agent(s) reported. '
            f'{active_streams} active anomaly stream(s). '
            + (f'Top SHAP feature: {top_feat}. ' if top_feat else '')
            + (f'Anomaly window: {attn_win}. ' if attn_win else '')
            + f'\n2) CROSS-DOMAIN CORRELATION: '
            + ('Multiple independent streams converge on same threat vector. Classification confidence elevated.'
               if active_streams >= 2 else
               'Single-source anomaly. Insufficient for high-confidence classification.')
            + f'\n3) SEVERITY JUSTIFICATION: {severity} assigned. Active streams={active_streams}.'
            + f'\n4) RECOMMENDED ACTION: {recs[severity]}'
        )

        return {
            'severity':       severity,
            'confidence_pct': confidence,
            'summary':        summaries[severity],
            'cot_reasoning':  cot,
            'recommendation': recs[severity],
            'attack_category': attack_cat,
            'shap_summary':   shap_summ,
            'attention_window': attn_win,
        }

    # ── Main synthesis ─────────────────────────────────────────────────
    def synthesise(self, if_event: dict = None, lstm_event: dict = None,
                   suricata_event: dict = None) -> IncidentReport:
        import hashlib, uuid

        evidence   = self._format_evidence(if_event, lstm_event, suricata_event)
        ts         = datetime.datetime.utcnow().isoformat()

        # Call Gemini or mock
        if self.genai_model is not None:
            result = self._call_gemini(evidence)
        else:
            result = self._mock_reasoning(evidence)

        # Build audit hash (tamper-evident)
        content_str = json.dumps({'ts': ts, 'evidence': evidence, 'result': result}, sort_keys=True)
        audit_hash  = hashlib.sha256(content_str.encode()).hexdigest()

        return IncidentReport(
            incident_id      = f'INC-{uuid.uuid4().hex[:8].upper()}',
            timestamp        = ts,
            severity         = result.get('severity', 'INFO'),
            confidence_pct   = result.get('confidence_pct', 0.0),
            summary          = result.get('summary', ''),
            evidence_list    = evidence.get('sources', []),
            cot_reasoning    = result.get('cot_reasoning', ''),
            shap_summary     = result.get('shap_summary', {}),
            attention_window = result.get('attention_window'),
            recommendation   = result.get('recommendation', ''),
            audit_hash       = audit_hash,
            attack_category  = result.get('attack_category', 'UNKNOWN'),
        )
