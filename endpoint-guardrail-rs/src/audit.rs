//! 구조화 감사 로그 (Architecture B 핵심 차별점).
//!
//! 가드레일 결정 1건마다 NDJSON 1줄을 기록합니다.
//! Architecture A(중앙 집중식)가 제공할 수 없는 **OS 수준 프로세스 귀속 정보**
//! (pid, process_name, process_path, os_user)를 모든 레코드에 포함합니다.
//!
//! # 출력 형식
//!
//! ```json
//! {"ts":"2026-05-15T14:30:00.123456789Z","pid":68965,"process_name":"curl",
//!  "process_path":"/usr/bin/curl","os_user":"z3rotig4r","peer":"127.0.0.1:54321",
//!  "host":"api.openai.com","blocked":true,"reason":"prompt_injection","layer":2,
//!  "latency_ms":0.01,"qhash":"5d426280","jwt_prefix":null}
//! ```
//!
//! # 사용법
//!
//! ```rust
//! let writer = AuditWriter::to_stdout();
//! // 또는: AuditWriter::to_file("/var/log/guardrail/audit.ndjson")?;
//! let writer = Arc::new(writer);
//!
//! writer.write(&AuditRecord { ... })?;
//! ```

use std::{
    fs::OpenOptions,
    io::{self, BufWriter, Write},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use serde::Serialize;

// ─── AuditRecord ─────────────────────────────────────────────────────────────

/// 가드레일 결정 1건에 대한 완전한 감사 레코드.
///
/// 모든 필드가 JSON으로 직렬화됩니다.
/// `pid` / `process_name` / `process_path` / `os_user` 는 Architecture B만 제공 가능.
#[derive(Debug, Serialize)]
pub struct AuditRecord {
    /// RFC 3339 + 나노초 타임스탬프 (UTC).
    pub ts: String,

    // ── OS 귀속 필드 (Architecture B 핵심 차별점) ────────────────────────
    /// 연결 프로세스의 PID. `/proc/net/tcp` 역추적.
    pub pid: u32,
    /// 프로세스 실행 파일 이름 (basename).
    pub process_name: String,
    /// 프로세스 실행 파일 절대 경로.
    pub process_path: String,
    /// 프로세스 OS 사용자명.
    pub os_user: String,

    // ── 네트워크 ─────────────────────────────────────────────────────────
    /// 클라이언트 IP:port.
    pub peer: String,
    /// CONNECT 터널 대상 호스트명 (SNI).
    pub host: String,

    // ── 가드레일 결정 ─────────────────────────────────────────────────────
    /// 차단 여부.
    pub blocked: bool,
    /// 차단 이유 (`pii_leakage` / `prompt_injection` / `confidential_data`). 통과 시 null.
    pub reason: Option<String>,
    /// 차단/통과를 결정한 레이어 (1=PII, 2=키워드, 3=ONNX).
    pub layer: u8,
    /// 가드레일 파이프라인 총 소요 시간(ms).
    pub latency_ms: f64,

    // ── 암호 감사 필드 ────────────────────────────────────────────────────
    /// 쿼리 SHA-256 16자 hex (안티 리플레이 기준값, Python 구현과 동일).
    pub qhash: String,
    /// 발행된 JWT의 앞 20자 (디버깅용; 비밀 노출 방지를 위해 잘라냄). 차단 시 null.
    pub jwt_prefix: Option<String>,
}

impl AuditRecord {
    /// 현재 UTC 시각을 나노초 RFC3339 문자열로 반환.
    pub fn now_ts() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = now.as_secs();
        let nanos = now.subsec_nanos();

        // Convert Unix timestamp → calendar fields (manual, no dep)
        let (year, month, day, hour, min, sec) = unix_to_utc(secs);
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{nanos:09}Z")
    }
}

// ─── AuditWriter ─────────────────────────────────────────────────────────────

/// 스레드 안전 NDJSON 감사 로그 writer.
///
/// `Mutex<BufWriter>` — 다수 tokio 작업이 동시에 write해도 라인 단위 원자성 보장.
pub struct AuditWriter {
    inner: Mutex<BufWriter<Box<dyn Write + Send>>>,
}

impl AuditWriter {
    /// stdout으로 출력하는 writer 생성.
    pub fn to_stdout() -> Self {
        Self {
            inner: Mutex::new(BufWriter::new(Box::new(io::stdout()))),
        }
    }

    /// 지정 파일 경로에 append 모드로 출력하는 writer 생성.
    pub fn to_file(path: &str) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("audit log open failed: {path}"))?;
        Ok(Self {
            inner: Mutex::new(BufWriter::new(Box::new(file))),
        })
    }

    /// `AuditRecord` 1건을 JSON 1줄로 기록 후 즉시 flush.
    pub fn write(&self, record: &AuditRecord) -> Result<()> {
        let json = serde_json::to_string(record).context("audit record serialization failed")?;
        let mut w = self.inner.lock().expect("audit writer mutex poisoned");
        writeln!(w, "{json}").context("audit write failed")?;
        w.flush().context("audit flush failed")?;
        Ok(())
    }
}

// ─── UTC 변환 (의존성 없는 수동 구현) ─────────────────────────────────────────

/// Unix timestamp(초) → (year, month, day, hour, min, sec) UTC.
fn unix_to_utc(ts: u64) -> (u32, u8, u8, u8, u8, u8) {
    let sec  = (ts % 60) as u8;
    let min  = ((ts / 60) % 60) as u8;
    let hour = ((ts / 3600) % 24) as u8;

    let days = ts / 86400;
    // Gregorian calendar epoch: 1970-01-01
    let mut y = 1970u32;
    let mut d = days;

    loop {
        let dy = if is_leap(y) { 366 } else { 365 };
        if d < dy { break; }
        d -= dy;
        y += 1;
    }

    let months = [31u64, if is_leap(y) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut m = 0u8;
    for (i, &ml) in months.iter().enumerate() {
        if d < ml { m = i as u8 + 1; break; }
        d -= ml;
    }

    (y, m, d as u8 + 1, hour, min, sec)
}

fn is_leap(y: u32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}
