"""
run.py — Ocean Guardian AI one-shot launcher.
Starts the FastAPI backend server. Open http://localhost:8000 for dashboard.

Usage:
    python run.py               # Start server only
    python run.py --demo        # Start + auto-run demo (normal + attacks)
    python run.py --port 8080   # Custom port
"""
import os, sys, argparse, threading, time, asyncio

# Path fix for relative imports
sys.path.insert(0, os.path.dirname(__file__))

# Create .env if not present
env_file = os.path.join(os.path.dirname(__file__), '.env')
env_example = os.path.join(os.path.dirname(__file__), '.env.example')
if not os.path.exists(env_file) and os.path.exists(env_example):
    import shutil
    shutil.copy(env_example, env_file)
    print('✓ Created .env from .env.example')

from dotenv import load_dotenv
load_dotenv(dotenv_path=env_file)

# ── Init __init__.py files so imports work ─────────────────────────────
for pkg in ['edge', 'edge/detection', 'edge/models', 'cloud', 'cloud/agents', 'simulator']:
    init = os.path.join(os.path.dirname(__file__), pkg, '__init__.py')
    os.makedirs(os.path.dirname(init), exist_ok=True)
    if not os.path.exists(init):
        open(init, 'w').close()

def run_demo(port: int):
    """Run automated demo: normal readings then all 5 attacks."""
    import httpx
    base = f'http://localhost:{port}'
    time.sleep(3)  # wait for server to start

    print('\n🎬 Running demo sequence…\n')

    # Phase 1: Normal
    print('Phase 1: Simulating 20 normal readings…')
    try:
        r = httpx.post(f'{base}/simulate-normal?count=20', timeout=30)
        print(f'  → {r.status_code}: {r.json().get("count")} readings')
    except Exception as e:
        print(f'  ✗ {e}')
    time.sleep(2)

    # Phase 2: All attacks
    for atk in ['A1', 'A2', 'A3', 'A4', 'A5']:
        print(f'Phase 2: Injecting attack {atk}…')
        try:
            r = httpx.post(f'{base}/inject-attack',
                          json={'attack_type': atk, 'pond_id': 'pond_A', 'steps': 6},
                          timeout=60)
            results = r.json().get('results', [])
            sevs    = [x.get('severity', 'INFO') for x in results]
            print(f'  → Severities: {sevs}')
        except Exception as e:
            print(f'  ✗ {e}')
        time.sleep(1.5)

    print('\n✅ Demo complete! Check dashboard at http://localhost:8000\n')


def main():
    parser = argparse.ArgumentParser(description='Ocean Guardian AI — Server')
    parser.add_argument('--port', type=int, default=8000, help='Port (default: 8000)')
    parser.add_argument('--demo', action='store_true', help='Auto-run demo after start')
    parser.add_argument('--reload', action='store_true', help='Enable hot reload (dev mode)')
    args = parser.parse_args()

    print('=' * 65)
    print('  🌊  Ocean Guardian AI — Multi-Agent IoT Security System')
    print('  PacketPhantom Team · ResFes 2026')
    print('=' * 65)
    print(f'  Dashboard : http://localhost:{args.port}')
    print(f'  API Docs  : http://localhost:{args.port}/docs')
    print(f'  WebSocket : ws://localhost:{args.port}/ws')
    print(f'  Mode      : {os.getenv("GEMINI_MODE", "mock")} (Gemini)')
    print('=' * 65)
    print()

    if args.demo:
        t = threading.Thread(target=run_demo, args=(args.port,), daemon=True)
        t.start()

    import uvicorn
    uvicorn.run(
        'cloud.api:app',
        host='0.0.0.0',
        port=args.port,
        reload=args.reload,
        log_level='info',
    )


if __name__ == '__main__':
    main()
