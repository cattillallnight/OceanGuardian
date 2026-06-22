"""
edge/detection/suricata_parser.py
Parses Suricata 7.0 EVE-JSON alerts for MQTT-layer threats.
In demo mode, simulates Suricata alerts based on MQTT payload analysis.
"""
import os, json, re, datetime, hmac, hashlib, random
from dataclasses import dataclass, field, asdict
from typing import Optional

HMAC_SECRET    = b'ocean_guardian_secret_2026'
DEVICE_WHITELIST = {'18:fe:34:a1:b2:c3', '18:fe:34:a1:b2:c4', '18:fe:34:a1:b2:c5'}  # Known ESPs

# Simulated Suricata rule SIDs
RULES = {
    9001: 'ET MQTT AUTH credential mismatch — possible rogue client',
    9002: 'ET MQTT REPLAY sequence number duplicate detected',
    9003: 'ET MQTT SUBSCRIBE wildcard subscription from unauthenticated client',
    9004: 'ET MQTT PUBLISH to restricted topic by unknown device',
    9005: 'ET MQTT PAYLOAD size anomaly — possible injection padding',
}


@dataclass
class SuricataThreatEvent:
    event_type:    str
    severity:      str              # LOW / MEDIUM / HIGH / CRITICAL
    src_ip:        str
    mac:           Optional[str]
    rule_sid:      Optional[int]
    rule_msg:      Optional[str]
    protocol:      str
    timestamp:     str
    abuse_score:   int              # 0–100 (AbuseIPDB mock)
    hmac_valid:    bool
    evidence:      dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


class SuricataParser:
    """
    Demo-mode Suricata parser: analyses MQTT payloads and generates
    EVE-JSON-equivalent threat events without requiring actual Suricata.
    """

    def __init__(self):
        self.seq_cache: dict[str, int] = {}  # sensor_key → last seq

    def _verify_hmac(self, payload: dict) -> bool:
        client_hmac = payload.get('hmac', '')
        clean = {k: v for k, v in payload.items() if k != 'hmac'}
        expected = hmac.new(HMAC_SECRET,
                            json.dumps(clean, sort_keys=True).encode(),
                            hashlib.sha256).hexdigest()[:16]
        return hmac.compare_digest(client_hmac, expected)

    def _check_replay(self, payload: dict) -> bool:
        """Detect duplicate sequence numbers or stale timestamps."""
        sensor_key = f"{payload.get('pond_id','?')}/{payload.get('node_id','?')}"
        seq = payload.get('seq', -1)

        last_seq = self.seq_cache.get(sensor_key, -1)
        if seq <= last_seq and last_seq >= 0:
            return True  # REPLAY: seq number not advancing
        self.seq_cache[sensor_key] = seq

        # Also check timestamp staleness (>60 min diff)
        ts_str = payload.get('timestamp', '')
        try:
            ts = datetime.datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
            age = abs((datetime.datetime.now(datetime.timezone.utc) - ts).total_seconds())
            if age > 3600:
                return True
        except Exception:
            pass
        return False

    def _check_unauth_device(self, payload: dict) -> bool:
        node_id = payload.get('node_id', '')
        mac     = payload.get('mac', '')
        return ('rogue' in node_id or 'stranger' in node_id or 'unknown' in node_id
                or (mac and mac.lower() not in DEVICE_WHITELIST))

    def analyse(self, payload: dict, src_ip: str = '192.168.1.X') -> Optional[SuricataThreatEvent]:
        """Analyse an MQTT payload and return a threat event if suspicious."""
        ts  = datetime.datetime.utcnow().isoformat()
        mac = payload.get('mac')

        hmac_valid  = self._verify_hmac(payload)
        is_replay   = self._check_replay(payload)
        is_unauth   = self._check_unauth_device(payload)

        events = []

        # Rule SID 9001 — HMAC mismatch
        if not hmac_valid:
            events.append(SuricataThreatEvent(
                event_type='alert', severity='CRITICAL',
                src_ip=src_ip, mac=mac,
                rule_sid=9001, rule_msg=RULES[9001],
                protocol='MQTT/TLS', timestamp=ts,
                abuse_score=self._mock_abuse_score(src_ip),
                hmac_valid=False,
                evidence={'hmac_mismatch': True, 'node_id': payload.get('node_id')}
            ))

        # Rule SID 9002 — Replay attack
        if is_replay:
            events.append(SuricataThreatEvent(
                event_type='alert', severity='HIGH',
                src_ip=src_ip, mac=mac,
                rule_sid=9002, rule_msg=RULES[9002],
                protocol='MQTT', timestamp=ts,
                abuse_score=self._mock_abuse_score(src_ip),
                hmac_valid=hmac_valid,
                evidence={'duplicate_seq': payload.get('seq'),
                          'stale_timestamp': payload.get('timestamp')}
            ))

        # Rule SID 9003/9004 — Unauthorised device
        if is_unauth:
            events.append(SuricataThreatEvent(
                event_type='alert', severity='HIGH',
                src_ip=src_ip, mac=mac,
                rule_sid=9003, rule_msg=RULES[9003],
                protocol='MQTT', timestamp=ts,
                abuse_score=self._mock_abuse_score(src_ip),
                hmac_valid=hmac_valid,
                evidence={'unknown_node': payload.get('node_id'),
                          'mac': mac, 'action': payload.get('action')}
            ))

        if not events:
            return None

        # Return highest-severity event
        sev_order = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
        return max(events, key=lambda e: sev_order.get(e.severity, 0))

    def _mock_abuse_score(self, ip: str) -> int:
        """Mock AbuseIPDB reputation score (0=clean, 100=known attacker)."""
        if any(x in ip for x in ['rogue', 'stranger', '10.0.0']):
            return random.randint(60, 95)
        return 0


# ── Quick test ─────────────────────────────────────────────────────────
if __name__ == '__main__':
    import random
    parser = SuricataParser()

    # Normal payload
    normal = {
        'pond_id': 'pond_A', 'node_id': 'node_1', 'seq': 5,
        'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'do': 6.5, 'ph': 7.8, 'temperature': 28.5, 'salinity': 15.0,
    }
    import hmac as _hmac, hashlib as _hs
    clean = {k: v for k, v in normal.items() if k != 'hmac'}
    normal['hmac'] = _hmac.new(b'ocean_guardian_secret_2026',
                                json.dumps(clean, sort_keys=True).encode(),
                                _hs.sha256).hexdigest()[:16]

    evt = parser.analyse(normal)
    print(f'Normal → {evt}')

    # Rogue device
    rogue = {**normal, 'node_id': 'rogue_device',
             'hmac': 'deadbeef00000000'}
    evt = parser.analyse(rogue, src_ip='10.0.0.99')
    if evt:
        print(f'Rogue  → SID:{evt.rule_sid}  sev:{evt.severity}  msg:{evt.rule_msg}')
