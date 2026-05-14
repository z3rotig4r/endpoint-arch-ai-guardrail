#!/usr/bin/env bash
# Smoke test: N=2 nodes, 20 queries — validates audit log schemas for both arches.
set -euo pipefail
cd "$(dirname "$0")/.."

N=2
QUERIES=20
RUN_ID="smoke_$(date +%s)"
JWT_SECRET="${JWT_SECRET:-experiment-secret-key-2026}"

cleanup() {
  docker compose -f docker-compose.arch-a.yml down --remove-orphans -v >/dev/null 2>&1 || true
  docker compose -f docker-compose.arch-b.yml down --remove-orphans -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p results/arch_a/"$RUN_ID" results/arch_b/"$RUN_ID"

# ══════════════════════════════════════════════════════════════════════════
echo ""
echo "╔══════════════════════════════════════╗"
echo "║  ARCH A smoke test (N=$N, Q=$QUERIES) ║"
echo "╚══════════════════════════════════════╝"

echo "  Starting infrastructure (nginx + 3 workers + mock_llm)..."
docker compose -f docker-compose.arch-a.yml up -d \
  nginx guardrail_worker_1 guardrail_worker_2 guardrail_worker_3 mock_llm_a \
  >/dev/null 2>&1

echo "  Waiting for workers (model warm-up ~60s)..."
for i in $(seq 1 90); do
  READY=$(docker compose -f docker-compose.arch-a.yml ps \
    guardrail_worker_1 guardrail_worker_2 guardrail_worker_3 2>/dev/null \
    | grep -c "healthy" || true)
  [[ "$READY" -eq 3 ]] && break
  sleep 2
done
echo "  Workers ready."

echo "  Launching $N clients..."
PIDS_A=()
for i in $(seq 1 $N); do
  NODE_ID="client-$(printf '%04d' $i)"
  RESULT_FILE="/results/arch_a/${RUN_ID}/arch_a_${NODE_ID}.jsonl"
  docker compose -f docker-compose.arch-a.yml run --rm \
    -e NODE_ID="$NODE_ID" \
    -e RUN_ID="$RUN_ID" \
    -e NUM_QUERIES="$QUERIES" \
    -e RESULT_FILE="$RESULT_FILE" \
    mock_client >/dev/null 2>&1 &
  PIDS_A+=($!)
done

for pid in "${PIDS_A[@]}"; do wait "$pid"; done
echo "  All Arch A clients done."

docker compose -f docker-compose.arch-a.yml down --remove-orphans -v >/dev/null 2>&1

# ══════════════════════════════════════════════════════════════════════════
echo ""
echo "╔══════════════════════════════════════╗"
echo "║  ARCH B smoke test (N=$N, Q=$QUERIES) ║"
echo "╚══════════════════════════════════════╝"

echo "  Starting mock_llm_b (JWT required)..."
docker compose -f docker-compose.arch-b.yml up -d mock_llm_b >/dev/null 2>&1
sleep 5

echo "  Launching $N user_nodes..."
PIDS_B=()
for i in $(seq 1 $N); do
  NODE_ID="node-$(printf '%04d' $i)"
  RESULT_FILE="/results/arch_b/${RUN_ID}/arch_b_${NODE_ID}.jsonl"
  LOG_FILE="/results/arch_b/${RUN_ID}/audit_${NODE_ID}.jsonl"
  docker compose -f docker-compose.arch-b.yml run --rm \
    -e NODE_ID="$NODE_ID" \
    -e RUN_ID="$RUN_ID" \
    -e NUM_QUERIES="$QUERIES" \
    -e RESULT_FILE="$RESULT_FILE" \
    -e LOG_FILE="$LOG_FILE" \
    -e JWT_SECRET="$JWT_SECRET" \
    -e OS_USER="$NODE_ID" \
    user_node >/dev/null 2>&1 &
  PIDS_B+=($!)
done

for pid in "${PIDS_B[@]}"; do wait "$pid"; done
echo "  All Arch B nodes done."

docker compose -f docker-compose.arch-b.yml down --remove-orphans -v >/dev/null 2>&1

# ══════════════════════════════════════════════════════════════════════════
echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║  AUDIT LOG SCHEMA INSPECTION                 ║"
echo "╚══════════════════════════════════════════════╝"

echo ""
echo "── Arch A: network-level log sample ──────────────────────────────────"
# Arch A workers write to a shared file (not per-run-id) since they're long-running
AUDIT_A="results/arch_a/audit.jsonl"
if [[ -f "$AUDIT_A" ]] && [[ -s "$AUDIT_A" ]]; then
  tail -1 "$AUDIT_A" | python3 -m json.tool
else
  echo "  (audit log not found at $AUDIT_A)"
fi

echo ""
echo "── Arch B: host-level log sample ─────────────────────────────────────"
AUDIT_B=$(find results/arch_b/"$RUN_ID" -name "audit_*.jsonl" | head -1)
if [[ -f "$AUDIT_B" ]]; then
  head -1 "$AUDIT_B" | python3 -m json.tool
else
  echo "  (audit log not found at $AUDIT_B)"
fi

echo ""
echo "── Latency summary ───────────────────────────────────────────────────"
python3 - "$RUN_ID" << 'PYEOF'
import json, sys, statistics
from pathlib import Path

run_id = sys.argv[1]
for arch, label in [("a", "Arch A (central)"), ("b", "Arch B (endpoint)")]:
    latencies = []
    for f in Path(f"results/arch_{arch}/{run_id}").glob("arch_*.jsonl"):
        for line in f.read_text().splitlines():
            try:
                r = json.loads(line)
                if "e2e_ms" in r:
                    latencies.append(r["e2e_ms"])
            except Exception:
                pass
    if latencies:
        s = sorted(latencies)
        p = lambda pct: s[int(len(s) * pct / 100)]
        blocked = sum(1 for f in Path(f"results/arch_{arch}/{run_id}").glob("arch_*.jsonl")
                      for line in f.read_text().splitlines()
                      if json.loads(line).get("blocked", False))
        print(f"  {label}: n={len(latencies)}, "
              f"P50={p(50):.1f}ms  P95={p(95):.1f}ms  P99={p(99):.1f}ms  "
              f"blocked={blocked}/{len(latencies)}")
    else:
        print(f"  {label}: no latency data found")
PYEOF

echo ""
echo "── Audit field coverage comparison ───────────────────────────────────"
python3 - "$RUN_ID" << 'PYEOF'
import json, sys
from pathlib import Path

def load_records(paths):
    records = []
    for f in paths:
        for line in Path(f).read_text().splitlines():
            try: records.append(json.loads(line))
            except: pass
    return records

def field_coverage(records):
    if not records:
        return {}
    all_keys = set(k for r in records for k in r)
    return {k: sum(1 for r in records if k in r and r[k] is not None) / len(records)
            for k in sorted(all_keys)}

run_id = sys.argv[1]

# Arch A: shared audit file (workers are long-running, write to fixed path)
arch_a_logs = list(Path("results/arch_a").glob("audit.jsonl"))
# Arch B: per-node audit files under run_id subdir
arch_b_logs = list(Path(f"results/arch_b/{run_id}").glob("audit_*.jsonl"))

cov_a = field_coverage(load_records(arch_a_logs))
cov_b = field_coverage(load_records(arch_b_logs))

all_fields = sorted(set(cov_a) | set(cov_b))
NETWORK  = {"schema","timestamp","source_ip","tls_session_id","query_hash","worker_id","action","reason","guardrail_ms"}
HOST     = {"schema","timestamp","node_id","pid","process_name","process_path","os_user","source_ip","query_hash","action","reason","guardrail_ms"}

print(f"  {'Field':<20} {'Arch A':>8} {'Arch B':>8}  Layer")
print(f"  {'-'*20} {'-------':>8} {'-------':>8}  -----")
for f in all_fields:
    a = f"{'✓' if cov_a.get(f,0)==1 else '–':>7}"
    b = f"{'✓' if cov_b.get(f,0)==1 else '–':>7}"
    layer = "network" if f in NETWORK - HOST else "host" if f in HOST - NETWORK else "common"
    print(f"  {f:<20} {a} {b}   {layer}")
PYEOF

echo ""
echo "════════════════════════════════════════"
echo "  Smoke test complete. RUN_ID=$RUN_ID"
echo "════════════════════════════════════════"
