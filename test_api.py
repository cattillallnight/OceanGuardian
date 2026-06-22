import urllib.request, json

# Test A1 injection
payload = json.dumps({'attack_type': 'A1', 'pond_id': 'pond_A', 'steps': 3}).encode()
req = urllib.request.Request(
    'http://localhost:8001/inject-attack',
    data=payload,
    headers={'Content-Type': 'application/json'},
    method='POST'
)
r    = urllib.request.urlopen(req, timeout=30)
data = json.loads(r.read())
print('Attack A1 result:')
for step in data.get('results', []):
    print('  step', step['step'], ': severity =', step['severity'], ' latency =', step['latency_ms'], 'ms')

# Test normal
req2 = urllib.request.Request('http://localhost:8001/simulate-normal?count=5', method='POST')
r2   = urllib.request.urlopen(req2, timeout=30)
data2 = json.loads(r2.read())
stats = data2.get('stats', {})
print('\nStats after normal sim:')
print('  total_readings:', stats.get('total_readings'))
print('  attacks_detected:', stats.get('attacks_detected'))
print('  avg_latency_ms:', stats.get('avg_latency_ms'))
