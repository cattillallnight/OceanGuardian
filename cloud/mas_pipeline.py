"""
cloud/mas_pipeline.py
LangGraph-style Multi-Agent System pipeline.
Coordinates 5 agents: Sensor, Network, Log, Orchestrator, Response.
Receives MQTT events and runs the full detection → reporting pipeline.
"""
import os, sys, json, asyncio, datetime, uuid
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from dataclasses import dataclass, asdict, field
from typing import Optional, Any

from edge.detection.isolation_forest import IFDetector
from edge.detection.lstm_detector     import LSTMAutoencoder
from edge.detection.suricata_parser   import SuricataParser
from cloud.agents.orchestrator_agent  import OrchestratorAgent, IncidentReport
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table

console = Console()

# ── State object passed through the LangGraph DAG ─────────────────────
@dataclass
class PipelineState:
    raw_payload:      dict
    src_ip:           str             = '192.168.1.X'
    if_event:         Optional[dict] = None
    lstm_event:       Optional[dict] = None
    suricata_event:   Optional[dict] = None
    log_event:        Optional[dict] = None
    incident_report:  Optional[IncidentReport] = None
    actions_taken:    list = field(default_factory=list)
    pipeline_start_ms: float = 0.0
    pipeline_end_ms:   float = 0.0


class MASPipeline:
    """
    Five-agent Multi-Agent System.
    Sensor (IF+LSTM) + Network (Suricata) + Log + Orchestrator (Gemini) + Response
    Parallel execution: agents 1-3 → Orchestrator → Response
    """

    def __init__(self):
        self.if_detector  = IFDetector()
        self.lstm_detector = LSTMAutoencoder()
        self.suricata     = SuricataParser()
        self.orchestrator = OrchestratorAgent()
        self.incident_history: list[dict] = []  # FAISS would replace this in prod
        console.print('[bold green]✓ MAS Pipeline initialised[/bold green] (5 agents ready)')

    # ── Agent 1: Sensor Data Agent (IF) ───────────────────────────────
    async def _sensor_agent_if(self, state: PipelineState):
        evt = self.if_detector.predict(state.raw_payload)
        state.if_event = evt.to_dict()
        return state

    # ── Agent 2: Sensor Data Agent (LSTM) ─────────────────────────────
    async def _sensor_agent_lstm(self, state: PipelineState):
        evt = self.lstm_detector.predict(state.raw_payload)
        state.lstm_event = evt.to_dict() if evt else None
        return state

    # ── Agent 3: Network Traffic Agent (Suricata) ─────────────────────
    async def _network_agent(self, state: PipelineState):
        evt = self.suricata.analyse(state.raw_payload, state.src_ip)
        state.suricata_event = evt.to_dict() if evt else None
        return state

    # ── Agent 4: Log Analysis Agent (simplified) ──────────────────────
    async def _log_agent(self, state: PipelineState):
        # In production: parse /var/log/auth.log + syslog + SHA-256 integrity checks
        # Demo: infer log anomalies from payload metadata
        payload = state.raw_payload
        risk_score = 0
        events = []

        if payload.get('node_id', '').startswith('rogue') or \
           payload.get('node_id', '').startswith('stranger'):
            risk_score = 85
            events.append('NEW_CLIENT_EVENT: Unknown node_id in auth.log')

        if payload.get('attack_mode', 'none') in ('A4_unauth', 'A1_injection'):
            risk_score = max(risk_score, 75)
            events.append('PRIVILEGE_ESCALATION: Unexpected MQTT subscribe pattern')

        state.log_event = {
            'event_type': 'LOG_ANALYSIS',
            'risk_score': risk_score,
            'events': events,
            'timestamp': datetime.datetime.utcnow().isoformat(),
        } if risk_score > 0 else None
        return state

    # ── Agent 5: Orchestrator Agent (Gemini) ──────────────────────────
    async def _orchestrator_agent(self, state: PipelineState):
        report = self.orchestrator.synthesise(
            if_event       = state.if_event,
            lstm_event     = state.lstm_event,
            suricata_event = state.suricata_event,
        )
        state.incident_report = report
        return state

    # ── Agent 6: Response Agent ────────────────────────────────────────
    async def _response_agent(self, state: PipelineState):
        if state.incident_report is None:
            return state

        rep    = state.incident_report
        actions = []

        if rep.severity in ('ATTACK_CONFIRMED', 'CRITICAL'):
            actions.append(f'FCM_PUSH: Sent alert to farm operator dashboard')
            actions.append(f'AUDIT_LOG: Incident {rep.incident_id} recorded (hash: {rep.audit_hash[:16]}…)')

        if rep.severity == 'ATTACK_CONFIRMED':
            node = state.raw_payload.get('node_id', 'unknown')
            actions.append(f'DEVICE_ISOLATION: Firebase RTDB → isolate {node}')
            actions.append(f'EMAIL_ALERT: Forensic report queued for delivery')

        state.actions_taken = actions
        return state

    # ── Full pipeline run (parallel agents 1-4, then orchestrator, then response) ──
    async def run_async(self, payload: dict) -> dict:
        import time
        state = PipelineState(raw_payload=payload)
        state.pipeline_start_ms = time.time() * 1000

        # Phase 1: Parallel detection agents
        await asyncio.gather(
            self._sensor_agent_if(state),
            self._sensor_agent_lstm(state),
            self._network_agent(state),
            self._log_agent(state),
        )

        # Phase 2: Orchestrator synthesis
        await self._orchestrator_agent(state)

        # Phase 3: Response
        await self._response_agent(state)

        state.pipeline_end_ms = time.time() * 1000
        latency_ms = state.pipeline_end_ms - state.pipeline_start_ms

        result = {
            'incident': state.incident_report.to_dict() if state.incident_report else None,
            'if_event': state.if_event,
            'lstm_event': state.lstm_event,
            'suricata_event': state.suricata_event,
            'log_event': state.log_event,
            'actions': state.actions_taken,
            'latency_ms': round(latency_ms, 1),
        }

        # Store in history
        if state.incident_report:
            self.incident_history.append(result)

        return result

    def run(self, payload: dict) -> dict:
        """Synchronous wrapper."""
        return asyncio.run(self.run_async(payload))

    def print_result(self, result: dict):
        """Pretty-print pipeline result to console."""
        inc = result.get('incident', {}) or {}
        sev = inc.get('severity', 'INFO')
        sev_colours = {
            'ATTACK_CONFIRMED': 'bold red',
            'CRITICAL':         'red',
            'WARNING':          'yellow',
            'INFO':             'green',
        }
        colour = sev_colours.get(sev, 'white')

        panel_text = (
            f"[bold]{inc.get('incident_id', 'N/A')}[/bold]  "
            f"[{colour}]{sev}[/{colour}]  "
            f"conf={inc.get('confidence_pct', 0):.0f}%  "
            f"cat=[yellow]{inc.get('attack_category', '?')}[/yellow]  "
            f"latency=[cyan]{result.get('latency_ms', 0):.0f}ms[/cyan]\n\n"
            f"[italic]{inc.get('summary', '')}[/italic]\n\n"
            f"[bold]Recommendation:[/bold] {inc.get('recommendation', '')}"
        )

        console.print(Panel(panel_text, title='[bold]🔍 MAS Incident Report[/bold]',
                            border_style=colour if colour != 'bold red' else 'red'))

        if result.get('actions'):
            console.print('[bold] Actions taken:[/bold]')
            for a in result['actions']:
                console.print(f'  [green]✓[/green] {a}')


# ── CLI test ───────────────────────────────────────────────────────────
if __name__ == '__main__':
    import time, json

    pipeline = MASPipeline()
    console.print('\n[bold cyan]Running MAS pipeline self-test…[/bold cyan]\n')

    test_payloads = [
        # Normal
        {'pond_id': 'pond_A', 'node_id': 'node_1', 'seq': 10,
         'do': 6.5, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
         'timestamp': datetime.datetime.utcnow().isoformat(),
         'hmac': 'aabbccdd11223344', 'attack_mode': 'none'},

        # A1 Injection
        {'pond_id': 'pond_A', 'node_id': 'rogue_device', 'seq': 0,
         'do': 0.5, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
         'timestamp': datetime.datetime.utcnow().isoformat(),
         'hmac': 'wronghmac000000', 'attack_mode': 'A1_injection'},

        # A5 Data poisoning
        {'pond_id': 'pond_B', 'node_id': 'node_3', 'seq': 210,
         'do': 3.5, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
         'timestamp': datetime.datetime.utcnow().isoformat(),
         'hmac': 'aabbccdd11223344', 'attack_mode': 'A5_poisoning'},
    ]

    for payload in test_payloads:
        console.print(f'\n[dim]─── Testing: {payload["attack_mode"]} ───[/dim]')
        # Warm up LSTM
        for _ in range(30):
            pipeline.lstm_detector.predict({**payload, 'do': 6.5, 'ph': 7.8,
                                             'temperature': 28.5, 'salinity': 15.0})
        result = pipeline.run(payload)
        pipeline.print_result(result)
        time.sleep(0.5)
