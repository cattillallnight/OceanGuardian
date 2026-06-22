"""
simulator/sensor_simulator.py
Simulates 3 aquaculture pond clusters × 4 ESP32 sensor nodes.
Generates realistic DO, pH, temperature, salinity readings + HMAC signing.
Publishes to MQTT every 30 s (configurable).
"""
import os, sys, json, time, random, hmac, hashlib, threading, math
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import paho.mqtt.client as mqtt
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.live import Live

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), '..', '.env'))

console = Console()

MQTT_HOST   = os.getenv('MQTT_HOST', 'localhost')
MQTT_PORT   = int(os.getenv('MQTT_PORT', 1883))
INTERVAL    = float(os.getenv('SENSOR_INTERVAL', 5))   # seconds (5s for demo)
HMAC_SECRET = b'ocean_guardian_secret_2026'

# ── Realistic aquaculture baseline ranges ─────────────────────────────
BASELINES = {
    'do':          {'mean': 6.5,  'std': 0.3,  'min': 4.0,  'max': 9.0},  # mg/L
    'ph':          {'mean': 7.8,  'std': 0.15, 'min': 6.5,  'max': 9.0},
    'temperature': {'mean': 28.5, 'std': 0.8,  'min': 20.0, 'max': 35.0}, # °C
    'salinity':    {'mean': 15.0, 'std': 1.0,  'min': 5.0,  'max': 35.0}, # ppt
}

seq_counters: dict[str, int] = {}

def generate_reading(pond_id: str, node_id: str, attack_mode: str = 'none', step: int = 0) -> dict:
    """Generate a realistic sensor reading, optionally injecting an attack pattern."""
    key = f'{pond_id}_{node_id}'
    seq  = seq_counters.get(key, 0)
    seq_counters[key] = seq + 1

    # Base readings with sinusoidal diurnal variation + noise
    t = time.time()
    diurnal = 0.5 * math.sin(2 * math.pi * t / 86400)

    data = {}
    for param, cfg in BASELINES.items():
        val = cfg['mean'] + diurnal * cfg['std'] + random.gauss(0, cfg['std'] * 0.3)
        val = max(cfg['min'], min(cfg['max'], val))
        data[param] = round(val, 3)

    # ── Inject attack patterns ─────────────────────────────────────────
    if attack_mode == 'sensor_drift':
        # A3: Gradual pH drift +0.1/reading
        data['ph'] = round(data['ph'] + 0.1 * step, 3)
    elif attack_mode == 'data_poisoning':
        # A5: Incremental DO decrement −0.3 mg/L per reading
        data['do'] = round(max(0, data['do'] - 0.3 * step), 3)
    elif attack_mode == 'replay':
        # A2: Return stale data (same values, old timestamp)
        pass  # timestamp will be manipulated by attack_injector
    elif attack_mode == 'injection':
        # A1: Spoof DO to dangerously low value
        data['do'] = 0.5
    elif attack_mode == 'spike':
        # Random spike anomaly for demo
        param = random.choice(list(data.keys()))
        data[param] = round(BASELINES[param]['mean'] * 2.5, 3)

    payload = {
        'pond_id':     pond_id,
        'node_id':     node_id,
        'timestamp':   datetime.now(timezone.utc).isoformat(),
        'seq':         seq,
        'attack_mode': attack_mode,
        **data,
    }

    # HMAC-SHA256 signing
    msg_bytes  = json.dumps({k: v for k, v in payload.items() if k != 'hmac'}, sort_keys=True).encode()
    payload['hmac'] = hmac.new(HMAC_SECRET, msg_bytes, hashlib.sha256).hexdigest()[:16]

    return payload


class SensorSimulator:
    PONDS = ['pond_A', 'pond_B', 'pond_C']
    NODES = ['node_1', 'node_2', 'node_3', 'node_4']

    def __init__(self):
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='sensor-simulator')
        self.client.on_connect    = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.running  = False
        self.counters = {}  # attack step counters

    def _on_connect(self, c, ud, flags, rc, props=None):
        console.print(f'[green]✓ MQTT connected[/green] → {MQTT_HOST}:{MQTT_PORT}')

    def _on_disconnect(self, c, ud, flags, rc, props=None):
        console.print('[yellow]⚠ MQTT disconnected[/yellow]')

    def connect(self):
        try:
            self.client.connect(MQTT_HOST, MQTT_PORT, keepalive=60)
            self.client.loop_start()
            return True
        except Exception as e:
            console.print(f'[red]✗ MQTT connect failed: {e}[/red]')
            console.print('[yellow]  Running in offline mode (no MQTT publish)[/yellow]')
            return False

    def publish(self, pond_id: str, node_id: str, attack_mode: str = 'none'):
        key    = f'{pond_id}_{node_id}'
        step   = self.counters.get(key, 0)
        reading = generate_reading(pond_id, node_id, attack_mode, step)
        self.counters[key] = step + 1

        topic   = f'aqua/pond/{pond_id}/sensor/{node_id}'
        payload = json.dumps(reading)
        try:
            self.client.publish(topic, payload, qos=1)
        except Exception:
            pass  # offline mode
        return reading

    def run_continuous(self, attack_mode: str = 'none'):
        """Publish all ponds/nodes in a loop."""
        self.running = True
        console.print(f'[bold cyan]🌊 Ocean Guardian AI — Sensor Simulator[/bold cyan]')
        console.print(f'   Attack mode: [yellow]{attack_mode}[/yellow]  |  Interval: {INTERVAL}s\n')

        while self.running:
            readings = []
            for pond in self.PONDS:
                for node in self.NODES:
                    r = self.publish(pond, node, attack_mode)
                    readings.append(r)
            self._print_table(readings)
            time.sleep(INTERVAL)

    def _print_table(self, readings: list):
        table = Table(title=f'[bold]Sensor Readings — {datetime.now().strftime("%H:%M:%S")}[/bold]',
                      show_header=True, header_style='bold magenta')
        table.add_column('Pond',  style='cyan',   width=10)
        table.add_column('Node',  style='cyan',   width=8)
        table.add_column('DO\n(mg/L)', justify='right', width=10)
        table.add_column('pH',         justify='right', width=8)
        table.add_column('Temp\n(°C)', justify='right', width=10)
        table.add_column('Sal\n(ppt)', justify='right', width=10)
        table.add_column('Mode',  style='yellow', width=14)

        for r in readings:
            do_col  = f"[red]{r['do']}[/red]"  if r['do'] < 4.0  else f"{r['do']}"
            ph_col  = f"[red]{r['ph']}[/red]"  if r['ph'] > 9.0  else f"{r['ph']}"
            tmp_col = f"[orange1]{r['temperature']}[/orange1]" if r['temperature'] > 33 else f"{r['temperature']}"
            table.add_row(r['pond_id'], r['node_id'], do_col, ph_col, tmp_col,
                          str(r['salinity']), r['attack_mode'])

        console.clear()
        console.print(table)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Ocean Guardian AI — Sensor Simulator')
    parser.add_argument('--attack', default='none',
                        choices=['none', 'sensor_drift', 'data_poisoning', 'replay', 'injection', 'spike'],
                        help='Inject attack pattern')
    args = parser.parse_args()

    sim = SensorSimulator()
    sim.connect()
    try:
        sim.run_continuous(attack_mode=args.attack)
    except KeyboardInterrupt:
        sim.running = False
        console.print('\n[bold red]Simulator stopped.[/bold red]')
