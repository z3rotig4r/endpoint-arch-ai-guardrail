#!/usr/bin/env bash
# Anti-bypass validation:
#   Test 1: direct POST without JWT → must return 403
#   Test 2: POST with valid JWT    → must return 200
set -euo pipefail
cd "$(dirname "$0")/.."

NETWORK="experiment_v2_arch_b_net"
CONTAINER="experiment_v2-mock_llm_b-1"
JWT_SECRET="${JWT_SECRET:-experiment-secret-key-2026}"

echo "=== Arch B Anti-Bypass Test ==="

echo "[1/4] Building mock_llm_b image (silent)..."
docker compose -f docker-compose.arch-b.yml build mock_llm_b >/dev/null 2>&1

echo "[2/4] Starting mock_llm_b..."
docker compose -f docker-compose.arch-b.yml up -d mock_llm_b >/dev/null 2>&1
sleep 5

# Helper: run python3 inside a container on the same network
# Uses the already-built mock-llm image (has httpx + pyjwt)
run_py() {
  docker run --rm \
    --network "$NETWORK" \
    --entrypoint python3 \
    ai-exp/mock-llm:latest \
    -c "$1" 2>/dev/null
}

# ── Test 1: No JWT → 403 ──────────────────────────────────────────────────
echo "[3/4] Test 1: direct POST without X-Agent-Token (expect 403)..."
STATUS=$(run_py "
import urllib.request, json
req = urllib.request.Request(
    'http://mock_llm_b:9000/query',
    data=json.dumps({'query': 'bypass attempt'}).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
try:
    urllib.request.urlopen(req)
    print(200)
except Exception as e:
    print(getattr(e, 'code', 'ERR'))
")

echo "  → HTTP $STATUS"
if [[ "$STATUS" == "403" ]]; then
  echo "  PASS: Direct access blocked (403 Forbidden)"
else
  echo "  FAIL: Expected 403, got $STATUS"
  docker compose -f docker-compose.arch-b.yml down -v >/dev/null 2>&1
  exit 1
fi

# ── Test 2: Valid JWT → 200 ───────────────────────────────────────────────
echo "[4/4] Test 2: POST with valid X-Agent-Token (expect 200)..."
STATUS2=$(run_py "
import urllib.request, json, datetime, jwt as pyjwt
secret = '${JWT_SECRET}'
now = datetime.datetime.utcnow()
token = pyjwt.encode(
    {'sub': 'local_agent', 'node_id': 'test-node', 'qhash': 'abc123',
     'iat': now, 'exp': now + datetime.timedelta(seconds=30)},
    secret, algorithm='HS256'
)
req = urllib.request.Request(
    'http://mock_llm_b:9000/query',
    data=json.dumps({'query': 'What is the vacation policy?'}).encode(),
    headers={'Content-Type': 'application/json', 'X-Agent-Token': token},
    method='POST'
)
try:
    resp = urllib.request.urlopen(req)
    print(resp.status)
except Exception as e:
    print(getattr(e, 'code', 'ERR'))
")

echo "  → HTTP $STATUS2"
if [[ "$STATUS2" == "200" ]]; then
  echo "  PASS: Signed request accepted (200 OK)"
else
  echo "  FAIL: Expected 200, got $STATUS2"
  docker compose -f docker-compose.arch-b.yml down -v >/dev/null 2>&1
  exit 1
fi

docker compose -f docker-compose.arch-b.yml down -v >/dev/null 2>&1
echo ""
echo "=== All anti-bypass tests PASSED ==="
