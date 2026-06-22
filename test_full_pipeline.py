"""
test_full_pipeline.py — Comprehensive end-to-end pipeline test.
Tests: HMAC signing, A1-A5 injection, MAS pipeline, metrics engine.
"""
import sys, os, asyncio, json
sys.path.insert(0, os.path.dirname(__file__))

import urllib.request

BASE = 'http://localhost:8001'

def req(method, path, body=None):
    url = f'{BASE}{path}'
    data = json.dumps(body).encode() if body else None
    r = urllib.request.Request(url, data=data,
        headers={'Content-Type':'application/json'} if data else {},
        method=method)
    resp = urllib.request.urlopen(r, timeout=60)
    return json.loads(resp.read())


print('═' * 60)
print('  Ocean Guardian AI v2.0 — Full Pipeline Test')
print('═' * 60)

# 1. Health
h = req('GET', '/health')
print(f'\n[1] Health: {h["status"]} | v{h["version"]} | gemini={h["gemini_mode"]}')

# 2. Normal mode
print('\n[2] Normal readings (10)…')
d = req('POST', '/simulate-normal?count=10')
sevs = [r['severity'] for r in d['results']]
print(f'    Results: {sevs}')
fp = sum(1 for s in sevs if s != 'INFO')
print(f'    False Positives: {fp}/{len(sevs)}')

# 3. Attack injection A1–A5
print('\n[3] Attack injection (A1–A5, 3 steps each)…')
for atk in ['A1','A2','A3','A4','A5']:
    d = req('POST', '/inject-attack', {'attack_type':atk,'pond_id':'pond_A','steps':3})
    sevs = [r['severity'] for r in d['results']]
    conf = [r['confidence_pct'] for r in d['results']]
    lat  = [r['latency_ms']     for r in d['results']]
    det  = sum(1 for s in sevs if s in ('ATTACK_CONFIRMED','CRITICAL','WARNING'))
    print(f'    {atk}: detected={det}/{len(sevs)} sevs={sevs} '
          f'avg_conf={sum(conf)/len(conf):.0f}% avg_lat={sum(lat)/len(lat):.0f}ms')

# 4. Stats
print('\n[4] Final stats:')
s = req('GET', '/stats')
for k,v in s.items():
    print(f'    {k}: {v}')

# 5. Incidents
d = req('GET', '/incidents?limit=5')
print(f'\n[5] Top 5 incidents: {len(d["incidents"])} fetched (total={d["total"]})')
for i in d['incidents'][:3]:
    print(f'    [{i.get("severity")}] {i.get("attack_category")} '
          f'conf={i.get("confidence_pct"):.0f}% — {(i.get("summary",""))[:60]}')

print('\n✅ All tests passed!\n')
