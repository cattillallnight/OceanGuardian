"""
simulator/attack_injector.py
Injects 5 MQTT-layer attack categories (A1–A5) for controlled experiments.
Standalone script — fires attack payloads directly to the MQTT broker.
"""
import os, sys, json, time, random, hmac, hashlib
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import paho.mqtt.client as mqtt
from datetime import datetime, timezone
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), '..', '.env'))

console = Console()
MQTT_HOST   = os.getenv('MQTT_HOST', 'localhost')
MQTT_PORT   = int(os.getenv('MQTT_PORT', 1883))
HMAC_SECRET = b'ocean_guardian_secret_2026'
BAD_SECRET  = b'attacker_wrong_key'

ATTACK_DESCRIPTIONS = {
    'A1': 'MQTT Injection        — rogue client, HMAC mismatch, invalid credentials',
    'A2': 'Replay Attack         — stale MQTT packet from t-120 min retransmitted',
    'A3': 'Sensor Drift          — gradual pH drift +0.1/reading × 6 hours',
    'A4': 'Unauthorised Device   — unknown MAC subscribes all topics, data exfiltration',
    'A5': 'Incremental Poisoning — DO decremented -0.3 mg/L per reading × 30 min',
}


def sign(payload: dict, secret: bytes = HMAC_SECRET) -> str:
    msg = json.dumps({k: v for k, v in payload.items() if k != 'hmac'}, sort_keys=True).encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()[:16]


class AttackInjector:
    def __init__(self):
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='attacker-node')
        self.connected = False

    def connect(self):
        try:
            self.client.connect(MQTT_HOST, MQTT_PORT, keepalive=30)
            self.client.loop_start()
            self.connected = True
            time.sleep(0.3)
        except Exception as e:
            console.print(f'[yellow]MQTT offline — printing payloads only: {e}[/yellow]')

    def _pub(self, topic, payload):
        msg = json.dumps(payload)
        if self.connected:
            self.client.publish(topic, msg, qos=1)
        console.print(f'  [dim]→ topic:[/dim] [cyan]{topic}[/cyan]')
        console.print(f'  [dim]→ payload:[/dim] {json.dumps(payload, indent=2)[:400]}')

    # ── A1: MQTT Injection ─────────────────────────────────────────────
    def attack_A1_injection(self, pond='pond_A', steps=5):
        console.print(Panel('[bold red]A1 — MQTT Injection[/bold red]\nRogue client publishes DO=0.5 with invalid HMAC', style='red'))
        for i in range(steps):
            payload = {
                'pond_id': pond, 'node_id': 'rogue_device',
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'seq': i, 'attack_mode': 'A1_injection',
                'do': 0.5, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
            }
            payload['hmac'] = sign(payload, BAD_SECRET)  # WRONG key → mismatch
            self._pub(f'aqua/pond/{pond}/sensor/rogue_00', payload)
            time.sleep(1)

    # ── A2: Replay Attack ──────────────────────────────────────────────
    def attack_A2_replay(self, pond='pond_B', steps=5):
        console.print(Panel('[bold red]A2 — Replay Attack[/bold red]\nStale packet from t-120min retransmitted', style='red'))
        stale_ts = '2026-04-06T08:00:00+00:00'  # 4 hours ago
        for i in range(steps):
            payload = {
                'pond_id': pond, 'node_id': 'node_1',
                'timestamp': stale_ts,   # OLD timestamp!
                'seq': 42,               # Duplicate seq
                'attack_mode': 'A2_replay',
                'do': 6.5, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
            }
            payload['hmac'] = sign(payload)
            self._pub(f'aqua/pond/{pond}/sensor/node_1', payload)
            time.sleep(1)

    # ── A3: Sensor Calibration Drift ───────────────────────────────────
    def attack_A3_drift(self, pond='pond_C', steps=10):
        console.print(Panel('[bold red]A3 — Sensor Drift[/bold red]\nGradual pH drift +0.1/reading (invisible to Z-score)', style='red'))
        base_ph = 7.8
        for i in range(steps):
            drifted_ph = round(base_ph + 0.1 * i, 2)
            payload = {
                'pond_id': pond, 'node_id': 'node_2',
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'seq': 100 + i, 'attack_mode': 'A3_drift',
                'do': 6.5, 'ph': drifted_ph, 'temperature': 28.5, 'salinity': 15.0,
            }
            payload['hmac'] = sign(payload)
            self._pub(f'aqua/pond/{pond}/sensor/node_2', payload)
            console.print(f'  [dim]  pH = {drifted_ph} (drift step {i})[/dim]')
            time.sleep(1)

    # ── A4: Unauthorised Device ────────────────────────────────────────
    def attack_A4_unauth(self, pond='pond_A', steps=3):
        console.print(Panel('[bold red]A4 — Unauthorised Device[/bold red]\nUnknown MAC subscribes all topics, exfiltrates data', style='red'))
        for i in range(steps):
            payload = {
                'pond_id': 'ALL', 'node_id': 'stranger_device',
                'mac': 'DE:AD:BE:EF:CA:FE',  # Not in whitelist
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'seq': i, 'attack_mode': 'A4_unauth',
                'action': 'SUBSCRIBE_ALL',
                'topic_filter': 'aqua/#',
                'do': 0, 'ph': 0, 'temperature': 0, 'salinity': 0,
            }
            payload['hmac'] = sign(payload, BAD_SECRET)
            self._pub('aqua/pond/all/sensor/stranger_00', payload)
            # Also subscribe to exfiltrate
            if self.connected:
                self.client.subscribe('aqua/#', qos=0)
            time.sleep(1)

    # ── A5: Incremental Data Poisoning ─────────────────────────────────
    def attack_A5_poisoning(self, pond='pond_B', steps=10):
        console.print(Panel('[bold red]A5 — Incremental Poisoning[/bold red]\nDO decremented -0.3 mg/L per reading × 30 min', style='red'))
        base_do = 6.5
        for i in range(steps):
            poisoned_do = round(max(0.0, base_do - 0.3 * i), 2)
            payload = {
                'pond_id': pond, 'node_id': 'node_3',
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'seq': 200 + i, 'attack_mode': 'A5_poisoning',
                'do': poisoned_do, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
            }
            payload['hmac'] = sign(payload)
            self._pub(f'aqua/pond/{pond}/sensor/node_3', payload)
            console.print(f'  [dim]  DO = {poisoned_do} mg/L (poison step {i})[/dim]')
            time.sleep(1)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Ocean Guardian AI — Attack Injector')
    parser.add_argument('attack', choices=['A1', 'A2', 'A3', 'A4', 'A5', 'ALL'],
                        help='Attack category to inject')
    parser.add_argument('--steps', type=int, default=5, help='Number of attack steps')
    args = parser.parse_args()

    console.print('[bold cyan]🔴 Ocean Guardian AI — Attack Injector[/bold cyan]')
    console.print(f'Target: [bold]{args.attack}[/bold]  |  Steps: {args.steps}\n')
    for k, v in ATTACK_DESCRIPTIONS.items():
        st = '[green]▶[/green]' if k == args.attack or args.attack == 'ALL' else '  '
        console.print(f'{st} [bold]{k}[/bold]: {v}')
    console.print()

    inj = AttackInjector()
    inj.connect()

    attacks = {
        'A1': inj.attack_A1_injection,
        'A2': inj.attack_A2_replay,
        'A3': inj.attack_A3_drift,
        'A4': inj.attack_A4_unauth,
        'A5': inj.attack_A5_poisoning,
    }

    if args.attack == 'ALL':
        for fn in attacks.values():
            fn(steps=args.steps)
            time.sleep(2)
    else:
        attacks[args.attack](steps=args.steps)

    console.print('\n[bold green]✓ Attack injection complete.[/bold green]')
