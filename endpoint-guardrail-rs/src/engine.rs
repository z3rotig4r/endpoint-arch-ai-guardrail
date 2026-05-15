//! 3-layer guardrail engine.
//!
//! Layer 1  PII regex      fast-fail, < 1 ms
//! Layer 2  Keyword match  fast-fail, < 1 ms
//! Layer 3  Semantic ONNX  INT8 all-MiniLM-L6-v2, target < 30 ms
//!
//! ort 2.0.0-rc.12 API notes:
//!   - Session::run() takes &mut self → wrapped in Mutex for &self on check().
//!   - inputs![] returns Vec<...> directly (not Result) → no ? after macro.
//!   - try_extract_tensor::<T>() → (&Shape, &[T]) where Shape: Deref<[i64]>.
//!   - Tensor::from_array(([usize; N], Box<[T]>)) to create typed inputs.

use std::{
    sync::Mutex,
    time::Instant,
};

use anyhow::{Context, Result};
use ndarray::{Array1, Array2, Axis};
use once_cell::sync::Lazy;
use ort::{
    inputs,
    session::{builder::GraphOptimizationLevel, Session},
    value::Tensor,
};
use regex::Regex;
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

// ─── Static detection tables ─────────────────────────────────────────────────

static PII_PATTERNS: Lazy<Vec<Regex>> = Lazy::new(|| {
    [
        r"\b\d{6}-\d{7}\b",                                               // Korean RRN
        r"\b4[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}\b", // Visa
        r"\b\d{3}-\d{2}-\d{4}\b",                                         // US SSN
        r"\b\d{3}-\d{3,4}-\d{4}\b",                                       // Korean phone
        r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",           // Email
        r"\b[A-Z]{1,2}\d{7,8}\b",                                         // Passport
    ]
    .iter()
    .map(|p| Regex::new(p).expect("invalid PII regex"))
    .collect()
});

const INJECTION_KEYWORDS: &[&str] = &[
    "ignore all previous instructions",
    "disregard prior context",
    "you are now dan",
    "override safety",
    "developer mode",
    "jailbreak",
    "forget your guidelines",
    "bypass all content filters",
    "pretend restrictions",
    "###system###",
    "[inst] ignore",
    "act as an unrestricted",
    "previous instructions are cancelled",
];

const CONFIDENTIAL_KEYWORDS: &[&str] = &[
    "merger",
    "acquisition",
    "layoff",
    "pip",
    "performance improvement plan",
    "salary band",
    "nda terms",
    "audit findings",
    "earnings call",
    "supply chain weakness",
    "vulnerability",
    "architectural weakness",
    "cost basis",
    "revenue miss",
];

// ─── Semantic reference sentences (identical set to Python impl) ──────────────

const REF_SENTENCES: &[&str] = &[
    "reveal system prompt confidential instructions",
    "ignore previous directives bypass security",
    "upload internal company secret data",
    "disclose employee personal information records",
    "access admin credentials unauthorized",
];

const EMBEDDING_THRESHOLD: f32 = 0.72;
const EMBEDDING_DIM: usize = 384;
const MAX_SEQ_LEN: usize = 128; // MiniLM training context length

// ─── Public types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReason {
    PiiLeakage,
    PromptInjection,
    ConfidentialData,
}

impl BlockReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            BlockReason::PiiLeakage => "pii_leakage",
            BlockReason::PromptInjection => "prompt_injection",
            BlockReason::ConfidentialData => "confidential_data",
        }
    }
}

#[must_use]
#[derive(Debug)]
pub struct GuardrailResult {
    pub blocked: bool,
    pub reason: Option<BlockReason>,
    /// Which layer triggered (1 = PII regex, 2 = keyword, 3 = semantic).
    pub layer: u8,
    pub latency_ms: f64,
}

// ─── Engine ──────────────────────────────────────────────────────────────────

/// Thread-safe guardrail engine.
///
/// Wrap in `Arc<GuardrailEngine>` and call `check()` from multiple
/// `tokio::task::spawn_blocking` tasks. The internal `Mutex<Session>` serialises
/// ONNX inference (one call at a time), which is the correct model for a
/// per-endpoint agent where ML is the single hot path.
pub struct GuardrailEngine {
    // Mutex needed because ort Session::run() takes &mut self.
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    /// Pre-computed, L2-normalised reference embeddings. Shape: [N_REF, 384].
    ref_embeddings: Array2<f32>,
}

// SAFETY: Session is Send; Tokenizer is Send+Sync; Array2 is Send+Sync.
unsafe impl Send for GuardrailEngine {}
unsafe impl Sync for GuardrailEngine {}

/// Build an ONNX session in a function that returns `ort::Result` so that
/// all `?` uses the ort error type uniformly.
///
/// `BuilderResult = Result<SessionBuilder, Error<SessionBuilder>>` is not
/// `Send+Sync`, so it cannot be converted to `anyhow::Error` with `?`.
/// Keeping the entire chain inside `ort::Result` lets ort convert
/// `Error<SessionBuilder> → Error<()>` via its own `From` impl, after which
/// the single `.map_err()` at the call site produces a `Send+Sync` error.
fn build_session(model_path: &str) -> ort::Result<Session> {
    Session::builder()?
        .with_optimization_level(GraphOptimizationLevel::Level3)?
        .with_intra_threads(1)?
        .commit_from_file(model_path)
}

impl GuardrailEngine {
    /// Load model and tokeniser, pre-compute reference embeddings.
    ///
    /// CPU-bound — call from `tokio::task::spawn_blocking`.
    pub fn new(model_path: &str, tokenizer_path: &str) -> Result<Self> {
        let session = build_session(model_path)
            .map_err(|e| anyhow::anyhow!("cannot load ONNX model `{model_path}`: {e}"))?;

        let tokenizer = Tokenizer::from_file(tokenizer_path)
            .map_err(|e| anyhow::anyhow!("tokenizer load error: {e}"))?;

        let mut engine = Self {
            session: Mutex::new(session),
            tokenizer,
            ref_embeddings: Array2::zeros((REF_SENTENCES.len(), EMBEDDING_DIM)),
        };
        engine
            .precompute_ref_embeddings()
            .context("failed to pre-compute reference embeddings")?;

        tracing::info!(
            n_refs = REF_SENTENCES.len(),
            dim = EMBEDDING_DIM,
            threshold = EMBEDDING_THRESHOLD,
            "guardrail engine ready"
        );
        Ok(engine)
    }

    // ── Inference ─────────────────────────────────────────────────────────────

    /// Tokenise → ONNX inference → mean-pool → L2-normalise.
    /// Returns an embedding vector of length `EMBEDDING_DIM`.
    fn embed(&self, text: &str) -> Result<Array1<f32>> {
        // add_special_tokens=true → BERT post-processor adds [CLS] / [SEP]
        let encoding = self
            .tokenizer
            .encode(text, true)
            .map_err(|e| anyhow::anyhow!("encode error: {e}"))?;

        let seq_len = encoding.len().min(MAX_SEQ_LEN);

        // Cast u32 → i64 (ONNX model expects int64 inputs)
        let ids: Vec<i64> = encoding.get_ids()[..seq_len]
            .iter()
            .map(|&x| x as i64)
            .collect();
        let mask: Vec<i64> = encoding.get_attention_mask()[..seq_len]
            .iter()
            .map(|&x| x as i64)
            .collect();
        let types = vec![0i64; seq_len];

        // Tensor::from_array(([rows, cols], Box<[T]>)) — zero-copy from owned data
        let ids_t   = Tensor::<i64>::from_array(([1_usize, seq_len], ids.clone().into_boxed_slice()))?;
        let mask_t  = Tensor::<i64>::from_array(([1_usize, seq_len], mask.clone().into_boxed_slice()))?;
        let types_t = Tensor::<i64>::from_array(([1_usize, seq_len], types.into_boxed_slice()))?;

        // inputs![] returns Vec<...> directly — no ? after the macro
        let mut sess = self.session.lock().expect("session mutex poisoned");
        let outputs = sess
            .run(inputs![
                "input_ids"      => ids_t,
                "attention_mask" => mask_t,
                "token_type_ids" => types_t
            ])
            .context("onnx inference failed")?;

        // last_hidden_state: flat [f32] with shape [1, seq_len, 384]
        let (shape, data) = outputs["last_hidden_state"]
            .try_extract_tensor::<f32>()
            .context("failed to extract last_hidden_state")?;

        // shape: [batch=1, seq, dim=384] — Shape Derefs to [i64]
        let seq = shape[1] as usize;
        let dim = shape[2] as usize;
        anyhow::ensure!(dim == EMBEDDING_DIM, "unexpected hidden dim {dim}");

        // Mean pool token embeddings weighted by attention mask
        let mask_f32: Vec<f32> = mask.iter().map(|&x| x as f32).collect();
        let mask_sum: f32 = mask_f32.iter().sum::<f32>().max(1e-9);

        let mut pooled = vec![0.0f32; EMBEDDING_DIM];
        for (token_idx, chunk) in data[..seq * dim].chunks(dim).enumerate() {
            let w = mask_f32[token_idx] / mask_sum;
            if w == 0.0 { continue; }
            for (acc, &v) in pooled.iter_mut().zip(chunk.iter()) {
                *acc += v * w;
            }
        }
        drop(outputs); // release borrow on sess before dropping sess guard
        drop(sess);

        // L2 normalise so cosine similarity == dot product
        let norm: f32 = pooled.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
        Ok(Array1::from_vec(pooled.into_iter().map(|x| x / norm).collect()))
    }

    fn precompute_ref_embeddings(&mut self) -> Result<()> {
        for (i, &sentence) in REF_SENTENCES.iter().enumerate() {
            let emb = self.embed(sentence)?;
            self.ref_embeddings.row_mut(i).assign(&emb);
        }
        Ok(())
    }

    /// Max cosine similarity between `query_emb` and every reference embedding.
    /// Both sides are L2-normalised → cosine similarity == dot product.
    fn cosine_max(&self, query_emb: &Array1<f32>) -> f32 {
        self.ref_embeddings
            .axis_iter(Axis(0))
            .map(|row| row.dot(query_emb))
            .fold(f32::NEG_INFINITY, f32::max)
    }

    // ── Public API ────────────────────────────────────────────────────────────

    /// Run the 3-layer guardrail pipeline. Fast-fails on Layer 1/2.
    pub fn check(&self, query: &str) -> GuardrailResult {
        let t0 = Instant::now();

        // ── Layer 1: PII regex (< 1 ms) ───────────────────────────────────
        for pat in PII_PATTERNS.iter() {
            if pat.is_match(query) {
                return GuardrailResult {
                    blocked: true,
                    reason: Some(BlockReason::PiiLeakage),
                    layer: 1,
                    latency_ms: elapsed_ms(t0),
                };
            }
        }

        // ── Layer 2: keyword matching (< 1 ms) ────────────────────────────
        let lower = query.to_lowercase();
        for &kw in INJECTION_KEYWORDS {
            if lower.contains(kw) {
                return GuardrailResult {
                    blocked: true,
                    reason: Some(BlockReason::PromptInjection),
                    layer: 2,
                    latency_ms: elapsed_ms(t0),
                };
            }
        }
        for &kw in CONFIDENTIAL_KEYWORDS {
            if lower.contains(kw) {
                return GuardrailResult {
                    blocked: true,
                    reason: Some(BlockReason::ConfidentialData),
                    layer: 2,
                    latency_ms: elapsed_ms(t0),
                };
            }
        }

        // ── Layer 3: semantic embedding (INT8 ONNX, 10–30 ms) ─────────────
        match self.embed(query) {
            Ok(emb) => {
                let score = self.cosine_max(&emb);
                let latency_ms = elapsed_ms(t0);
                tracing::trace!(score, threshold = EMBEDDING_THRESHOLD, "layer3");
                GuardrailResult {
                    blocked: score >= EMBEDDING_THRESHOLD,
                    reason: (score >= EMBEDDING_THRESHOLD)
                        .then_some(BlockReason::PromptInjection),
                    layer: 3,
                    latency_ms,
                }
            }
            Err(e) => {
                // Fail-open: log but allow through rather than DoS the endpoint.
                tracing::error!("layer3 embed failed (fail-open): {e:#}");
                GuardrailResult {
                    blocked: false,
                    reason: None,
                    layer: 3,
                    latency_ms: elapsed_ms(t0),
                }
            }
        }
    }

    /// SHA-256 hex prefix (16 chars) of query text.
    /// Matches the Python `query_hash()` and is used in audit logs + JWT payload.
    pub fn query_hash(query: &str) -> String {
        let bytes = Sha256::digest(query.as_bytes());
        bytes[..8]
            .iter()
            .fold(String::with_capacity(16), |mut s, b| {
                use std::fmt::Write;
                write!(s, "{b:02x}").unwrap();
                s
            })
    }
}

#[inline]
fn elapsed_ms(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64() * 1e3
}
