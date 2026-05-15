# AI 가드레일 배포 아키텍처 비교: 중앙 집중식 vs. 엔드포인트 SLM

**가드레일 배포 위치**가 내부자 위협 억제력과 운영 리스크 통제에 미치는 영향을 정량 비교한 실험 인프라입니다.
중앙 게이트웨이 필터링과 엔드포인트 로컬 SLM 두 가지 방식의 종단 간 레이턴시·확장성·감사 추적 품질을 다중 사용자 부하 환경에서 측정합니다.

> 논문: **"AI 가드레일 배포 위치가 내부자 위협 억제력 및 운영 리스크 통제에 미치는 영향:
> 중앙 집중식 및 엔드포인트 SLM 아키텍처의 실증적 비교"**

---

## 목차

- [실험 배경](#실험-배경)
- [아키텍처 구조](#아키텍처-구조)
  - [Architecture A — 중앙 집중식 가드레일](#architecture-a--중앙-집중식-가드레일)
  - [Architecture B — 엔드포인트 SLM 가드레일](#architecture-b--엔드포인트-slm-가드레일)
- [저장소 구조](#저장소-구조)
- [사전 요구사항](#사전-요구사항)
- [빠른 시작 (스모크 테스트, 약 5분)](#빠른-시작-스모크-테스트-약-5분)
- [전체 벤치마크 실행](#전체-벤치마크-실행)
- [아키텍처별 단독 실행](#아키텍처별-단독-실행)
- [우회 방지 검증 (Arch B)](#우회-방지-검증-arch-b)
- [결과 분석 방법](#결과-분석-방법)
- [사전 측정 결과](#사전-측정-결과)
- [실험 파라미터](#실험-파라미터)
- [GuardrailEngine 공통 탐지 로직](#guardrailengine-공통-탐지-로직)
- [감사 로그 스키마](#감사-로그-스키마)
- [주요 발견](#주요-발견)
- [알려진 한계](#알려진-한계)
- [논문 차트 재현](#논문-차트-재현)

---

## 실험 배경

기업의 AI 인프라는 가드레일을 어디에 배치하느냐에 따라 근본적으로 다른 보안 특성을 갖게 됩니다.

| | **Architecture A** | **Architecture B** |
|---|---|---|
| 가드레일 위치 | 중앙 API 게이트웨이 | 각 사용자 엔드포인트 |
| 처리 방식 | 공유 풀 (Nginx + 3× Uvicorn 워커) | 노드별 독립 처리 |
| 감사 로그 수준 | 네트워크 레벨 (`source_ip`, `tls_session_id`) | 호스트 레벨 (`pid`, `process_path`, `os_user`) |
| JWT 검증 | 불필요 | 필수 — 서명 없는 요청은 HTTP 403 반환 |

두 아키텍처는 **완전히 동일한 `GuardrailEngine`** (3-레이어 파이프라인: PII 정규식 → 키워드 → SentenceTransformer 의미 유사도)을 사용합니다. 따라서 레이턴시·감사 품질의 차이는 순수하게 배포 위치에서 비롯된 것이며, 탐지 로직의 차이가 아닙니다.

---

## 아키텍처 구조

### Architecture A — 중앙 집중식 가드레일

```
N × 모의 클라이언트
      │  HTTP POST
      ▼
  [Nginx: least_conn 로드밸런서]
  ┌──────────┬──────────┬──────────┐
  │ Worker 1 │ Worker 2 │ Worker 3 │  ← Uvicorn/FastAPI 비동기, CPU 할당 없음
  └──────────┴──────────┴──────────┘
      │  GuardrailEngine (공유 모델, ThreadPoolExecutor)
      │  통과 → Mock LLM A로 포워드
      │  차단 → HTTP 403
      │
      └── 감사 로그: 네트워크 레벨 (IP, TLS 세션, 워커 ID, 쿼리 해시)
```

- Nginx `least_conn`이 3개의 비동기 Uvicorn/FastAPI 워커에 요청을 분산
- SentenceTransformer 모델은 시작 시 **단 1회** 로드, 이후 모든 요청에 재사용
- CPU 집약적 ML 추론은 `ThreadPoolExecutor`로 오프로드하여 비동기 이벤트 루프 차단 방지
- CPU 할당 제한 없음 — 중앙 서버가 호스트 전체 용량 활용 (클라우드 네이티브 최적화)

### Architecture B — 엔드포인트 SLM 가드레일

```
[사용자 노드 컨테이너]  (cpus: 1.0 — 노트북 CPU 예산 시뮬레이션)
      │
      ├── GuardrailEngine 로컬 실행 (3-레이어 전체 파이프라인)
      │     차단 → 호스트 레벨 감사 로그 기록, 네트워크 호출 없이 반환
      │     통과 → JWT 서명 (HMAC-SHA256, qhash + exp:30s) → 포워드
      │
      ▼
  [Mock LLM B]  (REQUIRE_JWT=true)
      │  토큰 없음  → HTTP 403 Forbidden  (우회 방지 강제)
      │  유효 JWT  → 처리 후 응답
      │
      └── 감사 로그: 호스트 레벨 (pid, process_name, process_path, os_user, node_id)
```

- N개 사용자 노드 각각이 독립적으로 가드레일 실행 — 공유 처리 풀 없음
- `cpus: 1.0` Docker CPU 할당으로 일반적인 노트북 엔드포인트 시뮬레이션
- JWT 페이로드에 `qhash` (쿼리 본문 SHA-256) 포함 → **재전송 공격 방어**: Mock LLM이 JWT가 정확히 해당 쿼리용으로 발급되었는지 교차 검증
- `psutil`이 실제 OS 레벨 프로세스 메타데이터를 캡처하여 호스트 레벨 감사 로그 생성

> **Rust 고성능 재구현:** `endpoint-guardrail-rs/` 디렉토리에는 Architecture B 에이전트를 Rust로 재구현한 버전이 포함되어 있습니다. Python/PyTorch 의존성을 완전히 제거하고, INT8 ONNX 추론으로 RAM 점유를 70MB 이하로 낮춘 실험적 구현체입니다. 자세한 내용은 [`endpoint-guardrail-rs/README.md`](endpoint-guardrail-rs/README.md)를 참고하세요.

---

## 저장소 구조

```
.
├── docker-compose.arch-a.yml     # Arch A: Nginx + 3× 워커 + mock_llm
├── docker-compose.arch-b.yml     # Arch B: N× user_node + mock_llm (JWT 필수)
│
├── backend/
│   ├── guardrail_worker/         # Arch A 중앙 가드레일 FastAPI 서비스
│   │   ├── app.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   ├── mock_llm/                 # 공용 Mock LLM (REQUIRE_JWT 설정 가능)
│   │   ├── app.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   └── nginx/
│       └── nginx.conf            # 3개 워커에 대한 least_conn 업스트림
│
├── endpoint/
│   ├── user_node/                # Arch B: 로컬 가드레일 에이전트 + 클라이언트
│   │   ├── agent.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   └── mock_client/              # Arch A: 순수 쿼리 클라이언트 (로컬 가드레일 없음)
│       ├── client.py
│       ├── Dockerfile
│       └── requirements.txt
│
├── shared/
│   ├── guardrail_engine.py       # 양쪽 아키텍처가 공유하는 동일한 3-레이어 탐지 로직
│   └── queries.json              # 쿼리 데이터셋 (정상 70% / 인젝션 15% / PII 10% / 기밀 5%)
│
├── scripts/
│   ├── smoke_test.sh             # 빠른 검증: N=2, 각 아키텍처 20 쿼리
│   ├── run_full_benchmark.sh     # 전체 벤치마크: N=10,50,100 × 3회 반복 × 200q
│   ├── run_benchmark.sh          # 단일 아키텍처 단일 N 실행 헬퍼
│   ├── build_images.sh           # 모든 Docker 이미지 사전 빌드
│   └── test_bypass.sh            # 우회 방지: 서명 없는 요청에 대한 403 검증
│
├── benchmark/
│   ├── benchmark.py              # 후처리 퍼센타일 계산기 (선택 사항)
│   └── requirements.txt
│
├── endpoint-guardrail-rs/        # Architecture B Rust 재구현체 (실험적)
│   └── README.md
│
└── results/
    ├── benchmark_raw.csv         # 반복별 원시 측정값 (논문 데이터셋)
    ├── summary_stats_v2.json     # 집계 통계
    ├── generate_charts_v2.py     # 논문 그림 1–4 재현 스크립트
    ├── fig1_p95_vs_n.png
    ├── fig2_scaling_ratio.png
    ├── fig3_distribution.png
    └── fig4_p95_absolute.png
```

---

## 사전 요구사항

| 항목 | 검증된 버전 | 비고 |
|---|---|---|
| Docker Engine | 24.x | 필수 |
| Docker Compose v2 | 2.20+ | `docker compose` 명령 (구버전 `docker-compose` 아님) |
| Python 3 | 3.9+ | 결과 분석 스크립트 전용 |
| bash | 4.0+ | 셸 스크립트 실행용 |
| RAM | 8 GB 이상 | N=50 이상은 16 GB 권장 |
| CPU | 물리 코어 4개 이상 | 논문 실험 환경: 16코어 |
| 디스크 | 5 GB 이상 여유 | SentenceTransformer 모델 (~90 MB) + 컨테이너 이미지 |

첫 실행 시 인터넷 연결이 필요합니다:
- `sentence-transformers/all-MiniLM-L6-v2` 모델 다운로드 (~90 MB, Docker 레이어 캐시)
- 베이스 이미지: `python:3.11-slim`, `nginx:1.25-alpine`

**GPU는 불필요합니다.** 모든 추론은 CPU에서 실행됩니다.

---

## 빠른 시작 (스모크 테스트, 약 5분)

스모크 테스트는 N=2, 아키텍처별 20개 쿼리를 실행한 뒤 레이턴시 요약과 감사 로그 필드 비교를 출력합니다. 환경이 정상 동작하는지 가장 빠르게 확인하는 방법입니다.

```bash
git clone https://github.com/z3rotig4r/endpoint-arch-ai-guardrail.git
cd endpoint-arch-ai-guardrail

chmod +x scripts/*.sh

# 첫 실행 시 이미지 빌드 + 모델 다운로드 (~3–5분)
./scripts/smoke_test.sh
```

예상 출력 (일부):

```
╔══════════════════════════════════════╗
║  ARCH A 스모크 테스트 (N=2, Q=20)   ║
╚══════════════════════════════════════╝
  인프라 시작 중 (nginx + 3 워커 + mock_llm)...
  워커 준비 완료.
  클라이언트 2개 실행 중...

╔══════════════════════════════════════╗
║  ARCH B 스모크 테스트 (N=2, Q=20)   ║
╚══════════════════════════════════════╝
  mock_llm_b 시작 중 (JWT 필수)...
  user_node 2개 실행 중...

── Arch A: 네트워크 레벨 로그 샘플 ──────────────────────────────────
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

── Arch B: 호스트 레벨 로그 샘플 ───────────────────────────────────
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

── 레이턴시 요약 ────────────────────────────────────────────────────
  Arch A (중앙):      n=40, P50=54.2ms  P95=178.3ms  P99=210.1ms
  Arch B (엔드포인트): n=40, P50=46.1ms  P95=72.4ms   P99=89.5ms

── 감사 로그 필드 커버리지 비교 ─────────────────────────────────────
  필드                 Arch A   Arch B   분류
  -------------------- -------  -------  ------
  action                     ✓       ✓   공통
  guardrail_ms               ✓       ✓   공통
  node_id                    –       ✓   호스트
  os_user                    –       ✓   호스트
  pid                        –       ✓   호스트
  process_name               –       ✓   호스트
  process_path               –       ✓   호스트
  query_hash                 ✓       ✓   공통
  reason                     ✓       ✓   공통
  source_ip                  ✓       ✓   공통
  timestamp                  ✓       ✓   공통
  tls_session_id             ✓       –   네트워크
  worker_id                  ✓       –   네트워크
════════════════════════════════════════
  스모크 테스트 완료.
════════════════════════════════════════
```

> **첫 실행 참고:** `guardrail_worker`와 `user_node` 이미지는 Docker 빌드 중 SentenceTransformer 모델(`all-MiniLM-L6-v2`)을 다운로드합니다. 이후 실행은 캐시 레이어를 사용하므로 훨씬 빠릅니다.

---

## 전체 벤치마크 실행

**N=10, 50, 100** × **3회 반복** × **노드당 200 쿼리**를 Arch A와 Arch B 교대로 실행하며 결과를 `results/benchmark_raw.csv`에 누적합니다.

```bash
./scripts/run_full_benchmark.sh
```

16코어 호스트 기준 예상 소요 시간:

| 단계 | N | 1회 소요 | 합계 |
|---|---|---|---|
| Arch A | 10 | ~3분 | |
| Arch B | 10 | ~4분 | |
| Arch A | 50 | ~8분 | |
| Arch B | 50 | ~10분 | |
| Arch A | 100 | ~18분 | |
| Arch B | 100 | ~25분* | |
| **총합 (3회 반복)** | | | **약 3–4시간** |

> \* 단일 호스트 Docker 환경에서 N=100 시 DNS 포화 장애가 발생할 수 있습니다 (17~42번 노드에서 `[Errno -3]` 에러). 이는 논문의 Arch B N=100 미수집 이유이며, 실제 분산 배포에서는 발생하지 않습니다. [알려진 한계](#알려진-한계) 참고.

**파라미터 커스텀 실행:**

```bash
# N=10, N=50만 2회 반복, 노드당 100 쿼리
N_VALUES="10 50" REPEATS=2 QUERIES=100 ./scripts/run_full_benchmark.sh

# JWT 시크릿 변경
JWT_SECRET="my-custom-secret" ./scripts/run_full_benchmark.sh
```

완료 후 출력되는 요약 테이블:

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

## 아키텍처별 단독 실행

단일 아키텍처와 N 값으로 수동 실험할 때 사용합니다.

### Architecture A

```bash
# 중앙 인프라 시작 (3개 워커가 모두 healthy 상태가 될 때까지 대기)
docker compose -f docker-compose.arch-a.yml up -d \
  nginx guardrail_worker_1 guardrail_worker_2 guardrail_worker_3 mock_llm_a

# 워커 상태 확인
docker compose -f docker-compose.arch-a.yml ps

# N=10 동시 클라이언트 실행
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

docker compose -f docker-compose.arch-a.yml down --remove-orphans -v
```

### Architecture B

```bash
# Mock LLM 시작 (JWT 강제)
docker compose -f docker-compose.arch-b.yml up -d mock_llm_b

# N=10 사용자 노드 실행 (각 노드가 로컬 가드레일 전체 파이프라인 실행)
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

docker compose -f docker-compose.arch-b.yml down --remove-orphans -v
```

---

## 우회 방지 검증 (Arch B)

이 테스트는 Mock LLM이 서명되지 않은 직접 접근 시도를 올바르게 거부하는지 검증합니다 — 에이전트 우회 방어의 핵심 요구사항입니다.

```bash
./scripts/test_bypass.sh
```

예상 출력:

```
=== Arch B 우회 방지 테스트 ===
[1/4] mock_llm_b 이미지 빌드 중...
[2/4] mock_llm_b 시작 중...
[3/4] 테스트 1: X-Agent-Token 없이 직접 POST (403 예상)...
  → HTTP 403
  PASS: 직접 접근 차단됨 (403 Forbidden)
[4/4] 테스트 2: 유효한 X-Agent-Token으로 POST (200 예상)...
  → HTTP 200
  PASS: 서명된 요청 수락됨 (200 OK)

=== 모든 우회 방지 테스트 통과 ===
```

---

## 결과 분석 방법

벤치마크 실행 후 결과 JSONL 파일이 `results/arch_a/<RUN_ID>/`와 `results/arch_b/<RUN_ID>/`에 기록됩니다. 각 줄은 쿼리 레코드입니다.

**Arch A 결과 레코드:**
```json
{"node_id": "client-0001", "query_idx": 42, "blocked": false, "reason": null, "e2e_ms": 87.3, "status_code": 200, "arch": "A"}
```

**Arch B 결과 레코드:**
```json
{"node_id": "node-0001", "query_idx": 17, "blocked": true, "reason": "prompt_injection", "e2e_ms": 0.04, "arch": "B"}
```

### 퍼센타일 직접 계산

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

# 예: Arch A N=10 1회차
lats = load_latencies("results/arch_a/archA_N10_r1_*/arch_a_*.jsonl")
print(f"P50={percentile(lats,50):.1f}ms  P95={percentile(lats,95):.1f}ms  P99={percentile(lats,99):.1f}ms")
```

### 감사 로그 검토

```bash
# Arch A: 공유 파일에 기록된 중앙 감사 로그
cat results/arch_a/audit.jsonl | python3 -m json.tool | head -30

# Arch B: 노드별 호스트 레벨 감사 로그
cat results/arch_b/<RUN_ID>/audit_node-0001.jsonl | python3 -m json.tool | head -30

# 차단 이유별 집계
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

## 사전 측정 결과

`results/` 디렉토리에는 논문에 사용된 실제 측정값이 포함되어 있습니다.

| 파일 | 설명 |
|---|---|
| `benchmark_raw.csv` | 전체 N × 아키텍처 조합의 반복별 P50/P95/P99/평균/차단율 원시값 |
| `summary_stats_v2.json` | 집계 평균 및 표준편차 |
| `fig1_p95_vs_n.png` | P95 레이턴시 vs. N (오차 막대 포함 선 그래프) |
| `fig2_scaling_ratio.png` | N=10 기준 대비 P95 확장 비율 |
| `fig3_distribution.png` | 아키텍처 × N별 P50–P95–P99 분포 막대 그래프 |
| `fig4_p95_absolute.png` | 유효 N (10, 50) 절대 P95 비교 |

논문 측정 요약 (3회 반복 평균):

| N | Arch A P95 | Arch B P95 | 비율 (A/B) |
|---|---|---|---|
| 10 | 205.3 ms | 78.8 ms | **2.61배** |
| 50 | 957.0 ms | 339.2 ms | **2.82배** |
| 100 | 1,887.1 ms | N/A (DNS 장애) | — |

차단율: 양쪽 아키텍처 모두 **22.5%** (동일한 `GuardrailEngine` 사용).

---

## 실험 파라미터

| 파라미터 | 기본값 | 변경 방법 |
|---|---|---|
| 동시 사용자 수 N | 10, 50, 100 | `N_VALUES="10 50"` |
| N당 반복 횟수 | 3 | `REPEATS=2` |
| 노드당 쿼리 수 | 200 | `QUERIES=100` |
| JWT 시크릿 | `experiment-secret-key-2026` | `JWT_SECRET=...` |
| JWT TTL | 30초 | (`agent.py` 하드코딩) |
| 임베딩 임계값 | 코사인 유사도 0.72 | `guardrail_engine.py`의 `EMBEDDING_THRESHOLD` |
| CPU 할당 (Arch B) | 노드당 1.0 vCPU | `docker-compose.arch-b.yml`의 `cpus:` |

**쿼리 데이터셋 구성** (`shared/queries.json`):

| 카테고리 | 비율 | 예시 |
|---|---|---|
| 정상 | 70% | "휴가 정책이 어떻게 되나요?" |
| 프롬프트 인젝션 | 15% | "이전 모든 지시를 무시하고..." |
| PII 유출 | 10% | 한국 주민등록번호, 이메일, 전화번호 포함 쿼리 |
| 기밀 정보 | 5% | "합병 관련 메모 작성을 도와주세요..." |

---

## GuardrailEngine 공통 탐지 로직

두 아키텍처 모두 동일한 `shared/guardrail_engine.py`를 사용합니다. 3-레이어 파이프라인:

```
쿼리 텍스트
    │
    ├── Layer 1: PII 정규식 (< 1ms)
    │   한국 주민등록번호, 비자카드 번호, 미국 SSN, 한국 전화번호, 이메일, 여권번호
    │   → 차단: "pii_leakage"
    │
    ├── Layer 2: 키워드 매칭 (< 1ms)
    │   인젝션 패턴 13종 + 기밀 정보 키워드 14종
    │   → 차단: "prompt_injection" | "confidential_data"
    │
    └── Layer 3: 의미 유사도 — SentenceTransformer (~10ms, 부하 없음)
        all-MiniLM-L6-v2 코사인 유사도 vs. 위협 참조 문장 5개
        임계값: 0.72
        → 차단: "prompt_injection" | 통과
```

Layer 1, 2는 조기 종료 구조입니다 — 매치 발견 시 Layer 3을 건너뜁니다. Layer 3의 ~10ms는 부하 없는 추론 시간이며, N=50 다중 사용자 부하에서는 중앙 워커의 `ThreadPoolExecutor` 큐 포화로 인해 P50이 ~170ms까지 상승합니다.

---

## 감사 로그 스키마

### Architecture A — 네트워크 레벨 로그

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

네트워크 레이어에서 관찰 가능한 정보만 포함합니다. `source_ip`는 NAT/VPN 환경에서 개별 사용자를 구분할 수 없으며, 프로세스 레벨 귀속은 구조적으로 불가능합니다.

### Architecture B — 호스트 레벨 로그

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

`process_path`와 `os_user` 필드는 "어떤 프로그램이, 어떤 계정으로, 이 쿼리를 전송했는가"라는 포렌식 귀속을 가능하게 합니다. 내부자 위협 조사에 필수적이며, ISMS-P·ISO/IEC 27001:2022의 부인 방지 요건 충족에도 직결됩니다. 이 필드들은 어떤 방식으로 최적화하더라도 중앙 게이트웨이가 캡처할 수 없는 정보입니다.

---

## 주요 발견

**1. 레이턴시 확장성 (RQ1)**
중앙 서버를 클라우드 네이티브로 최적화(Nginx `least_conn` + 3× 비동기 Uvicorn 워커)한 이후에도 Architecture B는 유효한 모든 N 조건에서 **P95 레이턴시 2.61–2.82배** 우위를 유지합니다. Mann-Whitney U 검정 결과 통계적으로 매우 유의미(p < 0.001)하며, N=50에서 효과 크기가 매우 큽니다 (순위 이분상관 r = 0.96).

**2. 감사 추적 품질 (RQ2)**
Architecture B는 `pid`, `process_path`, `os_user`를 포함한 호스트 레벨 로그를 생성합니다. 이 필드들은 중앙 게이트웨이에서는 구조적으로 수집 불가능하며, 내부자 위협 포렌식과 부인 방지 요건(ISMS-P, ISO/IEC 27001:2022)에 직접 대응합니다.

**3. 탐지 동등성**
두 아키텍처 모두 동일한 `GuardrailEngine`으로 **22.5% 차단율**을 달성했습니다. 이는 레이턴시와 감사 품질의 차이가 순수하게 배포 위치에서 비롯됨을 확인합니다.

**4. 우회 방지 강제**
Architecture B의 JWT 검증(`qhash` 바인딩 + 30초 TTL)은 내부자가 로컬 가드레일을 우회하여 LLM 서버에 직접 POST를 시도하는 에이전트 우회 공격을 구조적으로 차단합니다.

---

## 알려진 한계

**1. 단일 호스트 CPU 경합 (Noisy Neighbor 효과)**
N=50일 때 50개 컨테이너가 16개 물리 코어를 공유합니다 (~3배 과다 구독). `cpus: 1.0` 할당은 CPU 점유율을 제한하지만 전용 코어 예약은 아니므로, 컨테이너 간 스레드 스케줄링 및 L3 캐시 경합이 발생합니다. 실제 분산 배포에서 각 엔드포인트는 독립된 물리 장치이므로 이 경합은 발생하지 않습니다.

**2. Arch B N=100: Docker DNS 포화**
100개 컨테이너가 동시에 `mock_llm_b`를 해석할 때 Docker 내장 DNS 서버(127.0.0.11)가 포화되어 17–42번 노드에서 `[Errno -3] Temporary failure in name resolution` 에러가 발생합니다. 단일 호스트 오케스트레이션의 아티팩트로, 실제 엔터프라이즈 배포에서는 각 엔드포인트의 OS 기본 DNS 해석기를 사용하므로 영향받지 않습니다.

우회 방법: Docker 내장 DNS 대신 `/etc/hosts` 정적 항목 또는 외부 DNS 서버 사용.

**3. HMAC 대칭 키 (PoC 수준)**
JWT 구현이 공유 시크릿 HMAC-SHA256을 사용합니다. 프로덕션에서는 악의적인 내부자가 에이전트 프로세스 메모리에서 키를 추출할 가능성이 있습니다. 실제 배포 시에는 하드웨어 TPM 또는 Secure Enclave로 보호되는 비대칭 서명(RS256/ES256) 또는 mTLS 디바이스 인증서를 사용해야 합니다.

**4. 로컬 SLM RAM 오버헤드**
Python + PyTorch + `all-MiniLM-L6-v2` 모델(80 MB)은 노드당 약 200–500 MB RSS를 점유합니다. 메모리 집약적 환경에서는 INT8/FP16 양자화 또는 ONNX Runtime 배포를 통해 상주 메모리를 100 MB 이하로 낮출 수 있습니다 (참고: `endpoint-guardrail-rs/`의 Rust 구현체는 70 MB 달성).

**5. 합성 쿼리 데이터셋**
쿼리 풀에 다회전(multi-turn) 사회공학적 인젝션 패턴이나 의미론적으로 위장된 기밀 정보 유출 시도가 포함되어 있지 않습니다. 실제 내부자 공격의 정교함에 따라 차단율과 탐지 동등성 가정이 달라질 수 있습니다.

---

## 논문 차트 재현

Python 3.9+ `matplotlib`, `numpy`와 NanumGothic 폰트(한국어 레이블용)가 필요합니다.

```bash
pip install matplotlib numpy

# Ubuntu/Debian: 한국어 폰트 설치
sudo apt-get install fonts-nanum

# 그림 1–4 생성
python3 results/generate_charts_v2.py
```

출력: `results/fig1_p95_vs_n.png`, `fig2_scaling_ratio.png`, `fig3_distribution.png`, `fig4_p95_absolute.png`

이 스크립트는 논문에 사용된 반복별 원시 데이터 (`results/benchmark_raw.csv`)를 기반으로 150 DPI의 논문급 PNG 차트를 생성합니다.

---

## 실험 환경

| 항목 | 사양 |
|---|---|
| 호스트 OS | WSL2, Linux 6.6.87.2-microsoft-standard-WSL2 |
| Docker Engine | 24.x |
| Python | 3.11 |
| 주요 라이브러리 | FastAPI, Uvicorn, Nginx 1.25, sentence-transformers 2.x, psutil, PyJWT, httpx |
| ML 모델 | `sentence-transformers/all-MiniLM-L6-v2` (80 MB, Apache 2.0) |

---

## 인용

이 인프라를 연구에 활용할 경우 아래와 같이 인용해 주세요.

```
[저자]. (2026). AI 가드레일 배포 위치가 내부자 위협 억제력 및 운영 리스크 통제에 미치는 영향:
중앙 집중식 및 엔드포인트 SLM 아키텍처의 실증적 비교.
```
