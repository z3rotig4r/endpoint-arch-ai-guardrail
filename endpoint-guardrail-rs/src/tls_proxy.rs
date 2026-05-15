//! TLS MITM proxy (Architecture B, Phase 2 + Phase 4).
//!
//! Flow:
//!   1. Client → TCP CONNECT host:port → proxy ACKs 200
//!   2. Client → TLS ClientHello → proxy presents SNI-matched leaf cert
//!   3. Proxy reads decrypted HTTP/1.1 request (up to BODY_LIMIT bytes)
//!   4. 3-layer GuardrailEngine runs + OS attribution resolved
//!   5a. Blocked → 403 JSON + AuditRecord(blocked=true) → connection closed
//!   5b. Allowed → JWT injected + AuditRecord(blocked=false) → upstream forward
//!   6. Proxy opens TLS connection to real upstream host:port
//!   7. Modified request forwarded; response piped back to client
//!
//! Non-CONNECT plain HTTP is ignored — LLM API traffic is always HTTPS.

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{
    audit::{AuditRecord, AuditWriter},
    cert::{make_server_tls_config, CertAuthority},
    crypto::JwtSigner,
    engine::GuardrailEngine,
    os_tracker,
};

const BODY_LIMIT: usize = 32 * 1024; // 32 KB inspection window
const READ_BUF: usize = 4096;

// ─── Public configuration ─────────────────────────────────────────────────────

pub struct ProxyConfig {
    pub bind_addr: SocketAddr,
    pub engine: Arc<GuardrailEngine>,
    pub jwt_signer: Arc<JwtSigner>,
    pub cert_authority: Arc<CertAuthority>,
    pub client_tls: Arc<rustls::ClientConfig>,
    /// NDJSON 감사 로그 writer. stdout 또는 파일.
    pub audit: Arc<AuditWriter>,
}

// ─── Listener loop ────────────────────────────────────────────────────────────

pub async fn run_proxy(cfg: Arc<ProxyConfig>) -> Result<()> {
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .with_context(|| format!("bind {} failed", cfg.bind_addr))?;

    tracing::info!(addr = %cfg.bind_addr, "TLS MITM proxy listening");

    loop {
        let (stream, peer) = listener.accept().await?;
        let cfg = Arc::clone(&cfg);
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, peer, cfg).await {
                tracing::warn!(peer = %peer, "connection error: {e:#}");
            }
        });
    }
}

// ─── Connection dispatch ──────────────────────────────────────────────────────

async fn handle_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ProxyConfig>,
) -> Result<()> {
    let mut buf = vec![0u8; READ_BUF];
    let n = stream.read(&mut buf).await.context("read initial bytes")?;
    if n == 0 {
        return Ok(());
    }
    buf.truncate(n);

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(&buf);

    match req.method {
        Some(m) if m.eq_ignore_ascii_case("CONNECT") => {
            let host_port = req.path.unwrap_or("").to_owned();
            handle_connect(stream, peer, host_port, cfg).await
        }
        _ => {
            tracing::debug!(peer = %peer, "non-CONNECT request; ignoring");
            Ok(())
        }
    }
}

// ─── CONNECT handler ─────────────────────────────────────────────────────────

async fn handle_connect(
    mut stream: TcpStream,
    peer: SocketAddr,
    host_port: String,
    cfg: Arc<ProxyConfig>,
) -> Result<()> {
    let (host, port) = parse_host_port(&host_port)
        .with_context(|| format!("bad CONNECT target `{host_port}`"))?;

    // ACK the CONNECT tunnel
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .context("write 200 failed")?;

    // ── OS attribution (Architecture B 핵심) ──────────────────────────────────
    let os_attr = os_tracker::lookup_by_local_port(peer.port()).ok();
    let (pid, process_name, process_path, os_user) = match &os_attr {
        Some(a) => (a.pid, a.process_name().to_owned(), a.process_path.clone(), a.os_user.clone()),
        None => (0, "unknown".into(), "unknown".into(), "unknown".into()),
    };
    tracing::debug!(pid, %process_name, host, port, "CONNECT tunnel established");

    // ── TLS termination (SNI 동적 인증서) ────────────────────────────────────
    let server_cfg = make_server_tls_config(Arc::clone(&cfg.cert_authority));
    let acceptor = TlsAcceptor::from(server_cfg);
    let mut client_tls = acceptor
        .accept(stream)
        .await
        .context("TLS accept from client failed")?;

    // ── 요청 읽기 ────────────────────────────────────────────────────────────
    let raw_req = read_http_request(&mut client_tls).await?;
    if raw_req.is_empty() {
        return Ok(());
    }

    let query_text = extract_query_text(&raw_req);

    // ── 가드레일 실행 (spawn_blocking) ───────────────────────────────────────
    let engine = Arc::clone(&cfg.engine);
    let qt = query_text.clone();
    let result = tokio::task::spawn_blocking(move || engine.check(&qt))
        .await
        .expect("spawn_blocking panicked");

    let qhash = GuardrailEngine::query_hash(&query_text);
    let reason_str = result.reason.as_ref().map(|r| r.as_str().to_owned());

    // ── Blocked ───────────────────────────────────────────────────────────────
    if result.blocked {
        // 감사 로그 기록 (차단)
        let record = AuditRecord {
            ts: AuditRecord::now_ts(),
            pid,
            process_name: process_name.clone(),
            process_path,
            os_user,
            peer: peer.to_string(),
            host: host.clone(),
            blocked: true,
            reason: reason_str.clone(),
            layer: result.layer,
            latency_ms: result.latency_ms,
            qhash: qhash.clone(),
            jwt_prefix: None,
        };
        if let Err(e) = cfg.audit.write(&record) {
            tracing::error!("audit write failed: {e:#}");
        }

        tracing::info!(
            pid, %process_name, host, layer = result.layer,
            reason = reason_str.as_deref().unwrap_or("-"),
            latency_ms = result.latency_ms,
            "BLOCKED"
        );

        let reason = reason_str.as_deref().unwrap_or("unknown");
        let body = format!(
            r#"{{"error":"guardrail_blocked","reason":"{}","layer":{}}}"#,
            reason, result.layer
        );
        let response = format!(
            "HTTP/1.1 403 Forbidden\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             X-Guardrail-Layer: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            result.layer,
            body
        );
        client_tls.write_all(response.as_bytes()).await?;
        return Ok(());
    }

    // ── Allowed: JWT 주입 + 감사 로그 ────────────────────────────────────────
    let token = cfg.jwt_signer.sign_token(&qhash)?;
    let jwt_prefix = token.get(..token.len().min(20)).map(|s| s.to_owned());

    let record = AuditRecord {
        ts: AuditRecord::now_ts(),
        pid,
        process_name: process_name.clone(),
        process_path,
        os_user,
        peer: peer.to_string(),
        host: host.clone(),
        blocked: false,
        reason: None,
        layer: result.layer,
        latency_ms: result.latency_ms,
        qhash: qhash.clone(),
        jwt_prefix: jwt_prefix.clone(),
    };
    if let Err(e) = cfg.audit.write(&record) {
        tracing::error!("audit write failed: {e:#}");
    }

    tracing::info!(
        pid, %process_name, host, layer = result.layer,
        latency_ms = result.latency_ms,
        qhash,
        "ALLOWED"
    );

    let modified_req = inject_jwt_header(&raw_req, &token)?;

    // ── 업스트림 연결 + 포워드 ────────────────────────────────────────────────
    let upstream_tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("TCP connect to {host}:{port} failed"))?;

    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| anyhow::anyhow!("invalid SNI hostname `{host}`"))?;

    let connector = TlsConnector::from(Arc::clone(&cfg.client_tls));
    let mut upstream_tls = connector
        .connect(server_name, upstream_tcp)
        .await
        .with_context(|| format!("TLS connect to {host}:{port} failed"))?;

    upstream_tls
        .write_all(&modified_req)
        .await
        .context("write to upstream failed")?;

    tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls)
        .await
        .context("bidirectional pipe failed")?;

    Ok(())
}

// ─── HTTP request reader ──────────────────────────────────────────────────────

async fn read_http_request<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncReadExt + Unpin,
{
    let mut buf = Vec::with_capacity(READ_BUF);
    let mut header_end: Option<usize> = None;

    while buf.len() < BODY_LIMIT {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => return Err(anyhow::anyhow!("read error: {e}")),
        }
        buf.push(byte[0]);

        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            header_end = Some(buf.len());
            break;
        }
    }

    let header_end = match header_end {
        Some(e) => e,
        None => return Ok(buf),
    };

    let content_length = parse_content_length(&buf[..header_end]).unwrap_or(0);
    let remaining = content_length.min(BODY_LIMIT - header_end);

    if remaining > 0 {
        let start = buf.len();
        buf.resize(start + remaining, 0);
        reader
            .read_exact(&mut buf[start..])
            .await
            .context("read request body")?;
    }

    Ok(buf)
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn parse_host_port(s: &str) -> Result<(String, u16)> {
    if let Some((h, p)) = s.rsplit_once(':') {
        let port: u16 = p.parse().context("invalid port in CONNECT target")?;
        Ok((h.to_owned(), port))
    } else {
        anyhow::bail!("CONNECT target missing port: `{s}`")
    }
}

fn parse_content_length(headers_bytes: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(headers_bytes).ok()?;
    text.lines().find_map(|line| {
        let l = line.to_ascii_lowercase();
        l.strip_prefix("content-length:").and_then(|v| v.trim().parse().ok())
    })
}

fn extract_query_text(raw: &[u8]) -> String {
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    let first_line = text.lines().next().unwrap_or("").to_owned();
    let body = text
        .find("\r\n\r\n")
        .map(|i| text[i + 4..].trim())
        .unwrap_or("");
    if body.is_empty() { first_line } else { format!("{first_line} {body}") }
}

fn inject_jwt_header(raw: &[u8], token: &str) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(raw).context("request is not valid UTF-8")?;
    let split = text
        .find("\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed request: no CRLF after request line"))?;
    let (request_line, rest) = text.split_at(split + 2);
    let injection = format!("X-Guardrail-Token: {token}\r\n");
    let mut out = Vec::with_capacity(raw.len() + injection.len());
    out.extend_from_slice(request_line.as_bytes());
    out.extend_from_slice(injection.as_bytes());
    out.extend_from_slice(rest.as_bytes());
    Ok(out)
}
