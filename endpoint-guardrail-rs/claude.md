# Project: Enterprise Endpoint AI Guardrail Agent (Rust)

## 1. Project Philosophy & Constraints (Karpathy's Way)
당신은 최고의 Rust 시스템 엔지니어입니다. 이 에이전트는 사용자의 랩탑 백그라운드에서 상시 구동되는 '엔터프라이즈 제로 트러스트(ZTA) 보안 에이전트'입니다.
* **Zero-bloat:** Python/PyTorch 절대 금지.
* **Low Memory:** INT8 양자화 모델 활용. 상시 RAM 점유율 50MB 이하 지향.
* **Zero-copy:** `String::clone()`을 최소화하고 `&str`, `Cow`, `into_parts()`를 적극 활용.
* **Async Safety:** CPU 집약적 작업(ML 추론)과 파일 I/O는 반드시 `tokio::task::spawn_blocking`으로 격리하여 스레드 기아(Starvation) 방지.

## 2. Step-by-Step Implementation Plan

한 번에 모든 것을 구현하지 마십시오. 아래 Phase를 하나씩 순차적으로 구현하고 확인을 받으십시오. 시작할 때 `cargo init`으로 프로젝트를 초기화하십시오.

### [Phase 1: ML Engine & OS Attribution]
* **ML Runtime (`engine.rs`):** `ort` (ONNX Runtime) 크레이트를 사용하여 `all-MiniLM-L6-v2`의 INT8 양자화 모델(`model_quantized.onnx`)을 로드하고 코사인 유사도를 계산합니다. (목표 레이턴시 30ms 이하)
* **OS Attribution (`os_tracker.rs`):** `/proc/net/tcp` 파싱을 통해 발신지 포트를 추적하여 해당 프로세스의 `(pid, process_path, os_user)`를 식별합니다.

### [Phase 2: TLS MITM Proxy & Crypto (Zero Trust 완결)]
* **Dynamic Certs (`cert.rs`):** `rcgen`을 활용하여 클라이언트의 SNI 도메인에 대한 Leaf 인증서를 동적으로 생성합니다.
* **Transparent Proxy (`tls_proxy.rs`):** `tokio-rustls`와 HTTP `CONNECT` 메서드를 처리하여 HTTPS 트래픽을 가로채고 복호화/재암호화 파이프라인을 구축합니다.
* **Crypto Anti-Replay (`crypto.rs`):** `/dev/urandom`으로 키를 생성하고 메모리 제로화(`Zeroizing`)를 적용합니다. 통과된 쿼리에는 RS256 JWT 서명을 부여하되, **반드시 페이로드에 쿼리 원문의 해시값(`query_hash`)을 포함**시켜 재전송 공격(Replay Attack)을 방어합니다.

### [Phase 3: OS Integration & Benchmarking (논문 데이터 추출)]
* **OS Installer (`src/bin/ca_installer.rs`):** 생성된 Root CA(`rootCA.pem`)를 OS(Linux/Windows) 인증서 저장소에 자동 등록/해제하는 CLI 도구를 작성합니다.
* **Paper Benchmarker (`src/bin/benchmark.rs`):** 동시 사용자 수 N(10, 50, 100)을 인자로 받아 N개의 비동기 Task가 프록시로 쿼리를 쏘고, P50/P95/P99 지연 시간(ms)과 에이전트 Peak RAM 사용량을 CSV로 출력하는 부하 테스트 도구를 작성합니다.

### [Phase 4: 보안 강화 및 논문 데이터 품질 개선]

Gemini 코드 리뷰 결과(`gemini_opinion.md`) 및 자체 정밀 평가에서 발견된 취약점과 개선 사항.

**Task 4-1: `models/download.sh` URL 수정**
- 현황: `model_quantized.onnx` HuggingFace URL이 404. `model_qint8_avx512.onnx`로 변경 필요.

**Task 4-2: `crypto.rs` — Zeroizing 완결 (논문 보안 주장 강화)**
- 현황: `JwtSigner { encoding_key: EncodingKey }` 에서 `EncodingKey.content: Vec<u8>` 이 drop 시 제로화되지 않음.
  `SecretDocument`는 제로화되었으나, `from_rsa_der()`로 복사된 바이트가 메모리에 잔존.
- 수정: `JwtSigner { key_der: Zeroizing<Vec<u8>> }` 로 원시 DER을 보관하고, `sign_token()` 호출 시마다
  `EncodingKey::from_rsa_der(&self.key_der)` 로 재구성. drop 시 `Zeroizing`이 key_der를 제로화.
- 오버헤드: `EncodingKey` 재구성 ~0.1ms — JWT 서명은 요청당 1회이므로 허용 범위.

**Task 4-3: `cert.rs` — `Mutex` → `RwLock` (동시성 개선)**
- 현황: `cache: Mutex<HashMap<String, Cached>>` — 캐시 히트 시에도 exclusive lock.
  100개 동시 연결이 같은 host에 접속 시 직렬화 발생.
- 수정: `cache: RwLock<HashMap<String, Cached>>` — read lock으로 히트 처리, write lock은 miss 시만.

**Task 4-4: `src/audit.rs` 신규 — 구조화 NDJSON 감사 로그 (Architecture B 핵심 차별점)**
- 현황: `tracing` 텍스트 로그만 존재. SIEM 연동·논문 증거자료로 부적합.
- 구현: 가드레일 결정 1건당 NDJSON 1줄:
  ```json
  {"ts":"2026-05-15T14:30:00Z","pid":68965,"process_name":"curl","process_path":"/usr/bin/curl",
   "os_user":"z3rotig4r","peer":"127.0.0.1:54321","host":"api.openai.com",
   "blocked":true,"reason":"prompt_injection","layer":2,"latency_ms":0.01,
   "qhash":"5d426280","jwt_prefix":null}
  ```
- `AuditWriter`: `Mutex<BufWriter<Box<dyn Write>>>` — stdout 또는 `--audit-log <file>` 지정 가능.

**Task 4-5: `tls_proxy.rs` — AuditWriter 통합**
- `ProxyConfig`에 `audit: Arc<AuditWriter>` 추가.
- `handle_connect()` 결정 직후 `audit.write(record)` 호출.

## 3. Execution Rules
* "Phase 1: `cargo init` 및 ML Engine 구현을 시작할까요?" 라고 묻고 대기하십시오.