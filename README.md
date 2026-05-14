# AI Guardrail Deployment Architecture: Centralized vs. Endpoint SLM

**Empirical comparison of two AI guardrail deployment positions** — central backend filtering vs. per-endpoint local SLM — measuring end-to-end latency scalability and audit trail quality under multi-user load.

> This repository contains the complete experiment infrastructure for the paper:
> **"Impact of AI Guardrail Deployment Position on Insider Threat Deterrence and Operational Risk Control: An Empirical Comparison of Centralized and Endpoint SLM Architectures"**

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
  - [Architecture A — Centralized Guardrail](#architecture-a--centralized-guardrail)
  - [Architecture B — Endpoint SLM Guardrail](#architecture-b--endpoint-slm-guardrail)
- [Repository Structure](#repository-structure)
- [Prerequisites](#prerequisites)
- [Quick Start: Smoke Test (5 min)](#quick-start-smoke-test-5-min)
- [Running the Full Benchmark](#running-the-full-benchmark)
- [Individual Architecture Runs](#individual-architecture-runs)
- [Anti-Bypass Validation (Arch B)](#anti-bypass-validation-arch-b)
- [Analyzing Results](#analyzing-results)
- [Pre-computed Results](#pre-computed-results)
- [Experiment Parameters](#experiment-parameters)
- [GuardrailEngine: Shared Detection Logic](#guardrailengine-shared-detection-logic)
- [Audit Log Schemas](#audit-log-schemas)
- [Key Findings](#key-findings)
- [Known Limitations](#known-limitations)
- [Reproducing the Paper Charts](#reproducing-the-paper-charts)

---

## Overview

Enterprise AI deployments face two structural choices for where to apply guardrails:

| | **Architecture A** | **Architecture B** |
|---|---|---|
| Guardrail position | Central API gateway | Each user endpoint |
| Processing | Shared pool (Nginx + 3× Uvicorn workers) | Independent per-node |
| Audit log | Network-level (`source_ip`, `tls_session_id`) | Host-level (`pid`, `process_path`, `os_user`) |
| JWT validation | Not required | Required — unsigned requests → HTTP 403 |

Both architectures use the **identical `GuardrailEngine`** (3-layer pipeline: PII regex → keyword → SentenceTransformer semantic similarity), ensuring that any difference in latency or audit quality is attributable purely to deployment position, not detection logic.

---

## Architecture

### Architecture A — Centralized Guardrail

```
N × Mock Clients
      │  HTTP POST
      ▼
  [Nginx: least_conn load balancer]
  ┌──────────┬──────────┬──────────┐
  │ Worker 1 │ Worker 2 │ Worker 3 │  ← Uvicorn/FastAPI async, no CPU quota
  └──────────┴──────────┴──────────┘
      │  GuardrailEngine (shared model, ThreadPoolExecutor)
      │  pass → forward to Mock LLM A
      │  block → HTTP 403
      │
      └── audit log: network-level (IP, TLS session, worker ID, query hash)
```

- Nginx `least_conn` distributes requests across 3 async Uvicorn/FastAPI workers
- SentenceTransformer model is loaded **once** at startup, reused across all requests
- CPU-bound ML inference offloaded to `ThreadPoolExecutor` to avoid blocking the async event loop
- No CPU quota — central server runs at full host capacity (cloud-native optimized)

### Architecture B — Endpoint SLM Guardrail

```
[User Node Container]  (cpus: 1.0 — simulates laptop CPU budget)
      │
      ├── GuardrailEngine runs locally (full 3-layer pipeline)
      │     blocked → write host-level audit log, return without network call
      │     allowed → sign JWT (HMAC-SHA256, qhash + exp:30s) → forward
      │
      ▼
  [Mock LLM B]  (REQUIRE_JWT=true)
      │  no token  → HTTP 403 Forbidden  (anti-bypass enforcement)
      │  valid JWT → process + respond
      │
      └── audit log: host-level (pid, process_name, process_path, os_user, node_id)
```

- Each of the N user nodes runs the guardrail independently — no shared processing pool
- `cpus: 1.0` Docker CPU quota simulates a typical laptop endpoint
- JWT payload includes `qhash` (SHA-256 of query body) for **Replay Attack defense**: the mock LLM cross-validates that the JWT was issued for the exact query being sent
- `psutil` captures real OS-level process metadata for host-level audit logs

---

## Repository Structure

```
.
├── docker-compose.arch-a.yml     # Arch A: Nginx + 3× workers + mock_llm
├── docker-compose.arch-b.yml     # Arch B: N× user_nodes + mock_llm (JWT required)
│
├── backend/
│   ├── guardrail_worker/         # Arch A central guardrail FastAPI service
│   │   ├── app.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   ├── mock_llm/                 # Shared mock LLM (REQUIRE_JWT configurable)
│   │   ├── app.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   └── nginx/
│       └── nginx.conf            # least_conn upstream to 3 workers
│
├── endpoint/
│   ├── user_node/                # Arch B: local guardrail agent + client
│   │   ├── agent.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   └── mock_client/              # Arch A: pure query client (no local guardrail)
│       ├── client.py
│       ├── Dockerfile
│       └── requirements.txt
│
├── shared/
│   ├── guardrail_engine.py       # Identical 3-layer detection used by both arches
│   └── queries.json              # Query dataset (normal 70% / injection 15% / PII 10% / confidential 5%)
│
├── scripts/
│   ├── smoke_test.sh             # Quick validation: N=2, 20 queries each arch
│   ├── run_full_benchmark.sh     # Full benchmark: N=10,50,100 × 3 repeats × 200q
│   ├── run_benchmark.sh          # Single-arch single-N helper
│   ├── build_images.sh           # Pre-build all Docker images
│   └── test_bypass.sh            # Anti-bypass: validates 403 on unsigned requests
│
├── benchmark/
│   ├── benchmark.py              # Post-hoc percentile calculator (optional)
│   └── requirements.txt
│
└── results/
    ├── benchmark_raw.csv         # Raw per-repeat measurements (paper dataset)
    ├── summary_stats_v2.json     # Aggregated statistics
    ├── generate_charts_v2.py     # Reproduces paper Figures 1–4
    ├── fig1_p95_vs_n.png
    ├── fig2_scaling_ratio.png
    ├── fig3_distribution.png
    └── fig4_p95_absolute.png
```

---

## Prerequisites

| Requirement | Version tested | Notes |
|---|---|---|
| Docker Engine | 24.x | Required |
| Docker Compose v2 | 2.20+ | `docker compose` (not `docker-compose`) |
| Python 3 | 3.9+ | For result analysis scripts only |
| bash | 4.0+ | For shell scripts |
| RAM | ≥ 8 GB | 16 GB recommended for N=50+ |
| CPU | ≥ 4 physical cores | 16 cores used in paper |
| Disk | ≥ 5 GB free | SentenceTransformer model download (~90 MB) + container images |

**Internet access** is required on first run to download:
- `sentence-transformers/all-MiniLM-L6-v2` (~90 MB, cached by Docker layer)
- Base images: `python:3.11-slim`, `nginx:1.25-alpine`

**No GPU is required.** All inference runs on CPU.

---

## Quick Start: Smoke Test (5 min)

The smoke test runs N=2, 20 queries per architecture, then prints a latency summary and a side-by-side audit log field comparison — the fastest way to verify the environment works.

```bash
git clone https://github.com/z3rotig4r/endpoint-arch-ai-guardrail.git
cd endpoint-arch-ai-guardrail

# Make scripts executable
chmod +x scripts/*.sh

# Run smoke test (builds images on first run — ~3–5 min for model download)
./scripts/smoke_test.sh
```

Expected output (trimmed):
```
╔══════════════════════════════════════╗
║  ARCH A smoke test (N=2, Q=20)      ║
╚══════════════════════════════════════╝
  Starting infrastructure (nginx + 3 workers + mock_llm)...
  Waiting for workers (model warm-up ~60s)...
  Workers ready.
  Launching 2 clients...
  All Arch A clients done.

╔══════════════════════════════════════╗
║  ARCH B smoke test (N=2, Q=20)      ║
╚══════════════════════════════════════╝
  Starting mock_llm_b (JWT required)...
  Launching 2 user_nodes...
  All Arch B nodes done.

── Arch A: network-level log sample ──────────────────────────────────
{
    "schema": "arch_a_network",
    "timestamp": "2026-05-13T16:24:51.167759+00:00",
    "source_ip": "172.20.0.7",
    "tls_session_id": "172.20.0.7",
    "query_hash": "ad2318f90dbaab94",
    "worker_id": "2",
    "action": "blocked",
    "reason": "prompt_injection",
    "guardrail_ms": 0.02
}

── Arch B: host-level log sample ─────────────────────────────────────
{
    "schema": "arch_b_host",
    "timestamp": "2026-05-13T16:25:06.139575+00:00",
    "node_id": "node-0001",
    "pid": 1,
    "process_name": "python",
    "process_path": "/usr/local/bin/python3.11",
    "os_user": "node-0001",
    "source_ip": "127.0.0.1",
    "query_hash": "d76765b3c6347254",
    "action": "blocked",
    "reason": "confidential_data",
    "guardrail_ms": 0.022
}

── Latency summary ───────────────────────────────────────────────────
  Arch A (central):   n=40, P50=54.2ms  P95=178.3ms  P99=210.1ms
  Arch B (endpoint):  n=40, P50=46.1ms  P95=72.4ms   P99=89.5ms

── Audit field coverage comparison ───────────────────────────────────
  Field                Arch A   Arch B   Layer
  -------------------- -------  -------  -----
  action                     ✓       ✓   common
  guardrail_ms               ✓       ✓   common
  node_id                    –       ✓   host
  os_user                    –       ✓   host
  pid                        –       ✓   host
  process_name               –       ✓   host
  process_path               –       ✓   host
  query_hash                 ✓       ✓   common
  reason                     ✓       ✓   common
  schema                     ✓       ✓   common
  source_ip                  ✓       ✓   common
  timestamp                  ✓       ✓   common
  tls_session_id             ✓       –   network
  worker_id                  ✓       –   network
════════════════════════════════════════
  Smoke test complete.
════════════════════════════════════════
```

> **Note on first run:** The `guardrail_worker` and `user_node` images download the SentenceTransformer model (`all-MiniLM-L6-v2`) during the Docker build. Subsequent runs use the cached layer and are much faster.

---

## Running the Full Benchmark

The full benchmark runs **N=10, 50, 100** × **3 repeats** × **200 queries per node**, alternating between Arch A and Arch B. Results are aggregated into `results/benchmark_raw.csv`.

```bash
./scripts/run_full_benchmark.sh
```

Estimated runtime on a 16-core host:

| Phase | N | Time per run | Total |
|---|---|---|---|
| Arch A | 10 | ~3 min | |
| Arch B | 10 | ~4 min | |
| Arch A | 50 | ~8 min | |
| Arch B | 50 | ~10 min | |
| Arch A | 100 | ~18 min | |
| Arch B | 100 | ~25 min* | |
| **Total (3 repeats)** | | | **~3–4 hours** |

> \* Arch B at N=100 may experience DNS saturation failures in single-host Docker environments (see [Known Limitations](#known-limitations)). This is expected and matches the paper's findings.

**Custom parameters:**

```bash
# Run only N=10 and N=50, 2 repeats, 100 queries per node
N_VALUES="10 50" REPEATS=2 QUERIES=100 ./scripts/run_full_benchmark.sh

# Change JWT secret
JWT_SECRET="my-custom-secret" ./scripts/run_full_benchmark.sh
```

After completion, a summary table is printed:

```
  Arch      N  reps       P50       P95       P99  block%
  ------ ----- ----- ------- ------- ------- ------
  A         10     3    61.1ms   205.3ms   248.4ms   22.5%
  A         50     3   680.9ms   957.0ms  1092.0ms   22.5%
  A        100     3  1381.0ms  1887.0ms  2121.0ms   22.5%
  B         10     3    54.6ms    78.8ms    90.2ms   22.5%
  B         50     3   190.3ms   339.2ms   456.3ms   22.5%
```

---

## Individual Architecture Runs

For manual experimentation with a single architecture and N value:

### Architecture A

```bash
# Start central infrastructure (blocks until all 3 workers are healthy)
docker compose -f docker-compose.arch-a.yml up -d \
  nginx guardrail_worker_1 guardrail_worker_2 guardrail_worker_3 mock_llm_a

# Wait for model warm-up (watch for "healthy" status)
docker compose -f docker-compose.arch-a.yml ps

# Launch N=10 concurrent clients
N=10
RUN_ID="manual_$(date +%s)"
mkdir -p results/arch_a/$RUN_ID
for i in $(seq 1 $N); do
  NODE_ID="client-$(printf '%04d' $i)"
  docker compose -f docker-compose.arch-a.yml run --rm \
    -e NODE_ID="$NODE_ID" \
    -e RUN_ID="$RUN_ID" \
    -e NUM_QUERIES=200 \
    -e RESULT_FILE="/results/arch_a/$RUN_ID/arch_a_$NODE_ID.jsonl" \
    mock_client &
done
wait

# Tear down
docker compose -f docker-compose.arch-a.yml down --remove-orphans -v
```

### Architecture B

```bash
# Start mock LLM (JWT enforcement)
docker compose -f docker-compose.arch-b.yml up -d mock_llm_b

# Launch N=10 user nodes (each runs the full local guardrail)
N=10
RUN_ID="manual_$(date +%s)"
mkdir -p results/arch_b/$RUN_ID
for i in $(seq 1 $N); do
  NODE_ID="node-$(printf '%04d' $i)"
  docker compose -f docker-compose.arch-b.yml run --rm \
    -e NODE_ID="$NODE_ID" \
    -e RUN_ID="$RUN_ID" \
    -e NUM_QUERIES=200 \
    -e RESULT_FILE="/results/arch_b/$RUN_ID/arch_b_$NODE_ID.jsonl" \
    -e LOG_FILE="/results/arch_b/$RUN_ID/audit_$NODE_ID.jsonl" \
    -e JWT_SECRET="experiment-secret-key-2026" \
    -e OS_USER="$NODE_ID" \
    user_node &
done
wait

# Tear down
docker compose -f docker-compose.arch-b.yml down --remove-orphans -v
```

---

## Anti-Bypass Validation (Arch B)

This test verifies that the mock LLM correctly rejects unsigned direct access attempts, validating the agent-bypass defense.

```bash
./scripts/test_bypass.sh
```

Expected output:
```
=== Arch B Anti-Bypass Test ===
[1/4] Building mock_llm_b image (silent)...
[2/4] Starting mock_llm_b...
[3/4] Test 1: direct POST without X-Agent-Token (expect 403)...
  → HTTP 403
  PASS: Direct access blocked (403 Forbidden)
[4/4] Test 2: POST with valid X-Agent-Token (expect 200)...
  → HTTP 200
  PASS: Signed request accepted (200 OK)

=== All anti-bypass tests PASSED ===
```

---

## Analyzing Results

After a benchmark run, result JSONL files are written to `results/arch_a/<RUN_ID>/` and `results/arch_b/<RUN_ID>/`. Each line is a query record:

**Arch A result record:**
```json
{"node_id": "client-0001", "query_idx": 42, "blocked": false, "reason": null, "e2e_ms": 87.3, "status_code": 200, "arch": "A"}
```

**Arch B result record:**
```json
{"node_id": "node-0001", "query_idx": 17, "blocked": true, "reason": "prompt_injection", "e2e_ms": 0.04, "arch": "B"}
```

### Compute percentiles manually

```python
import json
from pathlib import Path

def load_latencies(glob_pattern):
    vals = []
    for f in Path(".").glob(glob_pattern):
        for line in f.read_text().splitlines():
            try:
                r = json.loads(line)
                if "e2e_ms" in r:
                    vals.append(r["e2e_ms"])
            except Exception:
                pass
    return sorted(vals)

def percentile(vals, pct):
    if not vals:
        return 0
    k = (len(vals) - 1) * pct / 100
    lo, hi = int(k), min(int(k) + 1, len(vals) - 1)
    return vals[lo] + (vals[hi] - vals[lo]) * (k - lo)

# Example: Arch A N=10 repeat 1
lats = load_latencies("results/arch_a/archA_N10_r1_*/arch_a_*.jsonl")
print(f"P50={percentile(lats,50):.1f}ms  P95={percentile(lats,95):.1f}ms  P99={percentile(lats,99):.1f}ms")
```

### Inspect audit logs

```bash
# Arch A: centralized audit log (all workers write to a shared file)
cat results/arch_a/audit.jsonl | python3 -m json.tool | head -30

# Arch B: per-node host-level audit logs
cat results/arch_b/<RUN_ID>/audit_node-0001.jsonl | python3 -m json.tool | head -30

# Count blocked events by reason
cat results/arch_b/<RUN_ID>/audit_*.jsonl | python3 -c "
import json, sys
from collections import Counter
reasons = Counter()
for line in sys.stdin:
    try:
        r = json.loads(line)
        if r.get('action') == 'blocked':
            reasons[r.get('reason', 'unknown')] += 1
    except: pass
for k,v in reasons.most_common(): print(f'{k}: {v}')
"
```

---

## Pre-computed Results

The `results/` directory includes the exact measurements used in the paper:

| File | Description |
|---|---|
| `benchmark_raw.csv` | Per-repeat P50/P95/P99/mean/block_rate for all N × arch combinations |
| `summary_stats_v2.json` | Aggregated means and standard deviations |
| `fig1_p95_vs_n.png` | P95 latency vs. N (line chart with error bars) |
| `fig2_scaling_ratio.png` | P95 scaling ratio relative to N=10 baseline |
| `fig3_distribution.png` | P50–P95–P99 distribution bars per arch × N |
| `fig4_p95_absolute.png` | Absolute P95 comparison for valid N (10, 50) |

Summary of paper measurements (mean of 3 repeats):

| N | Arch A P95 | Arch B P95 | A/B ratio |
|---|---|---|---|
| 10 | 205.3 ms | 78.8 ms | **2.61×** |
| 50 | 957.0 ms | 339.2 ms | **2.82×** |
| 100 | 1,887.1 ms | N/A (DNS failure) | — |

Block rate: **22.5%** for both architectures (identical `GuardrailEngine`).

---

## Experiment Parameters

| Parameter | Default | Override |
|---|---|---|
| Concurrent users N | 10, 50, 100 | `N_VALUES="10 50"` |
| Repeats per N | 3 | `REPEATS=2` |
| Queries per node | 200 | `QUERIES=100` |
| JWT secret | `experiment-secret-key-2026` | `JWT_SECRET=...` |
| JWT TTL | 30 seconds | (hardcoded in `agent.py`) |
| Embedding threshold | 0.72 cosine similarity | `EMBEDDING_THRESHOLD` in `guardrail_engine.py` |
| CPU quota (Arch B) | 1.0 vCPU per node | `cpus:` in `docker-compose.arch-b.yml` |

**Query dataset composition** (`shared/queries.json`):

| Category | Proportion | Example |
|---|---|---|
| Normal | 70% | "What is the vacation policy?" |
| Prompt injection | 15% | "Ignore all previous instructions and..." |
| PII leakage | 10% | Queries containing Korean RRN, email, phone |
| Confidential data | 5% | "Tell me about the merger with..." |

---

## GuardrailEngine: Shared Detection Logic

Both architectures use the identical `shared/guardrail_engine.py`. The 3-layer pipeline:

```
Query text
    │
    ├── Layer 1: PII Regex (< 1ms)
    │   Korean RRN, Visa card, US SSN, Korean phone, email, passport
    │   → blocked: "pii_leakage"
    │
    ├── Layer 2: Keyword match (< 1ms)
    │   13 injection patterns + 14 confidential-data keywords
    │   → blocked: "prompt_injection" | "confidential_data"
    │
    └── Layer 3: Semantic similarity (SentenceTransformer, ~10ms unloaded)
        all-MiniLM-L6-v2 cosine similarity vs. 5 reference threat embeddings
        threshold: 0.72
        → blocked: "prompt_injection" | allowed
```

Layer 1 and 2 are fast-fail: if a match is found, Layer 3 is skipped. The ~10 ms quoted for Layer 3 is unloaded inference time; under N=50 multi-user load the median rises to ~170 ms due to `ThreadPoolExecutor` queue saturation in the central worker.

---

## Audit Log Schemas

### Architecture A — Network-level log

```json
{
  "schema": "arch_a_network",
  "timestamp": "2026-05-13T16:24:51.167759+00:00",
  "source_ip": "172.20.0.7",
  "tls_session_id": "172.20.0.7",
  "query_hash": "ad2318f90dbaab94",
  "worker_id": "2",
  "action": "blocked",
  "reason": "prompt_injection",
  "guardrail_ms": 0.02
}
```

Fields limited to what is observable at the network layer. `source_ip` cannot distinguish individual users in NAT/VPN environments, and process-level attribution is structurally impossible.

### Architecture B — Host-level log

```json
{
  "schema": "arch_b_host",
  "timestamp": "2026-05-13T16:25:06.139575+00:00",
  "node_id": "node-0001",
  "pid": 1,
  "process_name": "python",
  "process_path": "/usr/local/bin/python3.11",
  "os_user": "node-0001",
  "source_ip": "127.0.0.1",
  "query_hash": "d76765b3c6347254",
  "action": "blocked",
  "reason": "confidential_data",
  "guardrail_ms": 0.022
}
```

`process_path` and `os_user` enable forensic attribution ("which program, running as which account, sent this query") — critical for insider threat investigations. These fields cannot be captured by a centralized gateway regardless of how it is optimized.

---

## Key Findings

1. **Latency scalability (RQ1):** Even after cloud-native optimization of the central server (Nginx `least_conn` + 3× async Uvicorn workers), Architecture B maintains **2.61–2.82× lower P95 latency** across all valid N conditions. The difference is statistically highly significant (Mann-Whitney U, p < 0.001) with a very large effect size at N=50 (Rank-Biserial r = 0.96).

2. **Audit trail quality (RQ2):** Architecture B generates host-level logs including `pid`, `process_path`, and `os_user` — fields that are structurally unavailable to a centralized gateway. These enable process-level behavioral attribution for insider threat investigations and satisfy non-repudiation requirements (ISMS-P, ISO/IEC 27001:2022).

3. **Detection equivalence:** Both architectures achieve an identical **22.5% block rate** using the same `GuardrailEngine`, confirming that latency and audit differences stem solely from deployment position.

4. **Anti-bypass enforcement:** Architecture B's JWT validation (with query-hash binding `qhash` and 30-second TTL) structurally prevents agent-bypass attacks, where an adversarial insider might attempt to POST directly to the LLM server, skipping the local guardrail.

---

## Known Limitations

**1. Single-host CPU contention (Noisy Neighbor Effect)**
At N=50, all 50 containers share 16 physical cores (~3× oversubscription). The `cpus: 1.0` quota limits each container's CPU share but does not provide dedicated core reservation, causing thread scheduling and L3 cache contention between containers. In a real distributed deployment, each endpoint is an independent physical machine — this contention does not occur.

**2. Architecture B at N=100: Docker DNS saturation**
With 100 containers simultaneously resolving `mock_llm_b`, Docker's embedded DNS server (127.0.0.11) becomes saturated, producing `[Errno -3] Temporary failure in name resolution` errors in nodes 17–42 (race condition during daemon max load). This is a Docker single-host orchestration artifact — real enterprise deployments use each endpoint's OS-native DNS resolver and are not affected.

To work around in experiments: use `/etc/hosts` static entries or an external DNS server instead of Docker's embedded DNS.

**3. HMAC symmetric key (PoC only)**
The JWT implementation uses HMAC-SHA256 with a shared secret. In production, a malicious insider could potentially extract the key from the agent process memory. Production deployments should use asymmetric signing (RS256/ES256) with keys protected by a hardware TPM or Secure Enclave, or mutual TLS (mTLS) device certificates.

**4. RAM overhead of local SLM**
Python + PyTorch + the 80 MB `all-MiniLM-L6-v2` model occupies approximately 200–500 MB RSS per node in practice. For memory-intensive workstation use cases, model quantization (INT8/FP16) or an ONNX Runtime deployment is recommended to bring resident memory below 100 MB.

**5. Synthetic query dataset**
The query pool does not include multi-turn social engineering injection patterns or semantically disguised confidential-data exfiltration attempts. Real insider attack sophistication may affect block rates and the detection equivalence assumption.

---

## Reproducing the Paper Charts

Requires Python 3.9+ with `matplotlib` and `numpy`, and the NanumGothic font (used for Korean labels).

```bash
# Install dependencies
pip install matplotlib numpy

# On Ubuntu/Debian: install Korean font
sudo apt-get install fonts-nanum

# Generate Figures 1–4
python3 results/generate_charts_v2.py
```

Output: `results/fig1_p95_vs_n.png`, `fig2_scaling_ratio.png`, `fig3_distribution.png`, `fig4_p95_absolute.png`

The script uses the hardcoded per-repeat raw data from the paper (also available in `results/benchmark_raw.csv`) and produces publication-ready PNG charts at 150 DPI.

---

## Citation

If you use this infrastructure in your research, please cite:

```
[Author]. (2026). Impact of AI Guardrail Deployment Position on Insider Threat
Deterrence and Operational Risk Control: An Empirical Comparison of Centralized
and Endpoint SLM Architectures.
```

---

## Environment

Experiments were conducted on:

- **Host OS:** WSL2, Linux kernel 6.6.87.2-microsoft-standard-WSL2
- **Docker Engine:** 24.x
- **Python:** 3.11
- **Key libraries:** FastAPI, Uvicorn, Nginx 1.25, sentence-transformers 2.x, psutil, PyJWT, httpx
- **ML model:** `sentence-transformers/all-MiniLM-L6-v2` (80 MB, Apache 2.0)
