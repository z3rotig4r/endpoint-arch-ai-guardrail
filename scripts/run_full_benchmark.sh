#!/usr/bin/env bash
# Full benchmark: N=10,50,100 × 3 repeats × 200 queries
# Results → results/benchmark_raw.csv
set -euo pipefail
cd "$(dirname "$0")/.."

N_VALUES="${N_VALUES:-10 50 100}"
REPEATS="${REPEATS:-3}"
QUERIES="${QUERIES:-200}"
JWT_SECRET="${JWT_SECRET:-experiment-secret-key-2026}"
CSV="results/benchmark_raw.csv"

mkdir -p results

# ── CSV header ────────────────────────────────────────────────────────────
if [[ ! -f "$CSV" ]]; then
  echo "arch,N,repeat,run_id,p50_ms,p95_ms,p99_ms,mean_ms,block_rate,timestamp" > "$CSV"
fi

# ── helpers ───────────────────────────────────────────────────────────────
percentile() {
  local pct=$1; shift
  python3 -c "
import sys, json, statistics
vals = [json.loads(l)['e2e_ms'] for f in sys.argv[1:]
        for l in open(f) if 'e2e_ms' in json.loads(l)]
if not vals: print(0); sys.exit()
s = sorted(vals)
k = (len(s)-1)*${pct}/100; lo,hi=int(k),min(int(k)+1,len(s)-1)
print(round(s[lo]+(s[hi]-s[lo])*(k-lo), 2))
" "$@"
}

summary_stats() {
  python3 -c "
import sys, json, statistics
vals=[]; blocked=0; total=0
for f in sys.argv[1:]:
  for l in open(f):
    try:
      r=json.loads(l)
      if 'e2e_ms' in r:
        vals.append(r['e2e_ms']); total+=1
        if r.get('blocked'): blocked+=1
    except: pass
if not vals: print('0,0,0,0,0'); sys.exit()
s=sorted(vals)
p=lambda pct: round(s[int((len(s)-1)*pct/100)],2)
print(f'{p(50)},{p(95)},{p(99)},{round(statistics.mean(vals),2)},{round(blocked/total,4)}')
" "$@"
}

down_all() {
  docker compose -f docker-compose.arch-a.yml down --remove-orphans -v >/dev/null 2>&1 || true
  docker compose -f docker-compose.arch-b.yml down --remove-orphans -v >/dev/null 2>&1 || true
}

# ── Arch A run ────────────────────────────────────────────────────────────
run_arch_a() {
  local N=$1 REP=$2
  local RUN_ID="archA_N${N}_r${REP}_$(date +%s)"
  local DIR="results/arch_a/${RUN_ID}"
  mkdir -p "$DIR"

  echo ""
  echo "┌─ Arch A | N=$N | repeat=$REP/$REPEATS | $RUN_ID"

  # Start infra (rebuild only if changed, otherwise cached)
  docker compose -f docker-compose.arch-a.yml up -d \
    nginx guardrail_worker_1 guardrail_worker_2 guardrail_worker_3 mock_llm_a \
    >/dev/null 2>&1

  # Wait for all 3 workers to be healthy
  echo "│  Waiting for workers (model warm-up)..."
  local waited=0
  while true; do
    local ready
    ready=$(docker compose -f docker-compose.arch-a.yml ps \
      guardrail_worker_1 guardrail_worker_2 guardrail_worker_3 2>/dev/null \
      | grep -c "healthy" || true)
    [[ "$ready" -ge 3 ]] && break
    sleep 5; waited=$((waited+5))
    [[ $waited -ge 180 ]] && { echo "│  ERROR: workers not healthy after 3min"; return 1; }
  done
  echo "│  Workers ready. Launching $N clients..."

  local PIDS=()
  for i in $(seq 1 "$N"); do
    local NODE_ID
    NODE_ID="client-$(printf '%04d' "$i")"
    local RESULT_FILE="/results/arch_a/${RUN_ID}/arch_a_${NODE_ID}.jsonl"
    docker compose -f docker-compose.arch-a.yml run --rm \
      -e NODE_ID="$NODE_ID" \
      -e RUN_ID="$RUN_ID" \
      -e NUM_QUERIES="$QUERIES" \
      -e RESULT_FILE="$RESULT_FILE" \
      mock_client >/dev/null 2>&1 &
    PIDS+=($!)
    sleep 0.1
  done

  local failed=0
  for pid in "${PIDS[@]}"; do
    wait "$pid" || failed=$((failed+1))
  done
  echo "│  Done (failed containers: $failed)"

  local FILES=("$DIR"/arch_a_*.jsonl)
  if [[ ${#FILES[@]} -eq 0 ]] || [[ ! -f "${FILES[0]}" ]]; then
    echo "│  WARNING: no result files found"
    return 1
  fi

  local STATS
  STATS=$(summary_stats "${FILES[@]}")
  local TS
  TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  echo "A,$N,$REP,$RUN_ID,$STATS,$TS" >> "$CSV"
  echo "└─ P50=$(echo "$STATS"|cut -d, -f1)ms  P95=$(echo "$STATS"|cut -d, -f2)ms  P99=$(echo "$STATS"|cut -d, -f3)ms  block=$(echo "$STATS"|cut -d, -f5)"
}

# ── Arch B run ────────────────────────────────────────────────────────────
run_arch_b() {
  local N=$1 REP=$2
  local RUN_ID="archB_N${N}_r${REP}_$(date +%s)"
  local DIR="results/arch_b/${RUN_ID}"
  mkdir -p "$DIR"

  echo ""
  echo "┌─ Arch B | N=$N | repeat=$REP/$REPEATS | $RUN_ID"

  docker compose -f docker-compose.arch-b.yml up -d mock_llm_b >/dev/null 2>&1
  sleep 5

  echo "│  Launching $N user_nodes (cpus:1.0 each)..."
  local PIDS=()
  for i in $(seq 1 "$N"); do
    local NODE_ID
    NODE_ID="node-$(printf '%04d' "$i")"
    local RESULT_FILE="/results/arch_b/${RUN_ID}/arch_b_${NODE_ID}.jsonl"
    local LOG_FILE="/results/arch_b/${RUN_ID}/audit_${NODE_ID}.jsonl"
    docker compose -f docker-compose.arch-b.yml run --rm \
      -e NODE_ID="$NODE_ID" \
      -e RUN_ID="$RUN_ID" \
      -e NUM_QUERIES="$QUERIES" \
      -e RESULT_FILE="$RESULT_FILE" \
      -e LOG_FILE="$LOG_FILE" \
      -e JWT_SECRET="$JWT_SECRET" \
      -e OS_USER="$NODE_ID" \
      user_node >/dev/null 2>&1 &
    PIDS+=($!)
    sleep 0.3   # stagger to reduce model-load burst
  done

  local failed=0
  for pid in "${PIDS[@]}"; do
    wait "$pid" || failed=$((failed+1))
  done
  echo "│  Done (failed containers: $failed)"

  local FILES=("$DIR"/arch_b_*.jsonl)
  if [[ ${#FILES[@]} -eq 0 ]] || [[ ! -f "${FILES[0]}" ]]; then
    echo "│  WARNING: no result files (possible OOM). Skipping."
    return 1
  fi

  local STATS
  STATS=$(summary_stats "${FILES[@]}")
  local TS
  TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  echo "B,$N,$REP,$RUN_ID,$STATS,$TS" >> "$CSV"
  echo "└─ P50=$(echo "$STATS"|cut -d, -f1)ms  P95=$(echo "$STATS"|cut -d, -f2)ms  P99=$(echo "$STATS"|cut -d, -f3)ms  block=$(echo "$STATS"|cut -d, -f5)"
}

# ── Main loop ─────────────────────────────────────────────────────────────
echo "=================================================="
echo "  Full Benchmark Start"
echo "  N: $N_VALUES | Repeats: $REPEATS | Queries: $QUERIES"
echo "  CSV: $CSV"
echo "=================================================="

down_all

for N in $N_VALUES; do
  for REP in $(seq 1 "$REPEATS"); do
    run_arch_a "$N" "$REP" || true
    docker compose -f docker-compose.arch-a.yml down --remove-orphans -v >/dev/null 2>&1 || true
    sleep 8

    run_arch_b "$N" "$REP" || true
    docker compose -f docker-compose.arch-b.yml down --remove-orphans -v >/dev/null 2>&1 || true
    sleep 8
  done
done

down_all

# ── Final summary table ───────────────────────────────────────────────────
echo ""
echo "=================================================="
echo "  RESULTS SUMMARY"
echo "=================================================="
python3 - << 'PYEOF'
import csv, statistics
from pathlib import Path
from collections import defaultdict

rows = []
with open("results/benchmark_raw.csv") as f:
    for r in csv.DictReader(f):
        rows.append(r)

# Group by (arch, N) and average across repeats
groups = defaultdict(list)
for r in rows:
    groups[(r["arch"], int(r["N"]))].append(r)

print(f"\n  {'Arch':<6} {'N':>5} {'reps':>5} {'P50':>9} {'P95':>9} {'P99':>9} {'block%':>8}")
print(f"  {'-'*6} {'-----':>5} {'-----':>5} {'-------':>9} {'-------':>9} {'-------':>9} {'------':>8}")
for (arch, n), grp in sorted(groups.items()):
    p50 = statistics.mean(float(r["p50_ms"]) for r in grp)
    p95 = statistics.mean(float(r["p95_ms"]) for r in grp)
    p99 = statistics.mean(float(r["p99_ms"]) for r in grp)
    br  = statistics.mean(float(r["block_rate"]) for r in grp)
    print(f"  {arch:<6} {n:>5} {len(grp):>5} {p50:>9.1f} {p95:>9.1f} {p99:>9.1f} {br*100:>7.1f}%")
PYEOF

echo ""
echo "Full results → $CSV"
echo "=================================================="
