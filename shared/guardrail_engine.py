"""
Shared guardrail engine — identical logic used by both Arch A (central worker)
and Arch B (local agent). Audit log schema differs per deployment context.
"""
import re
import json
import time
import hashlib
import os
from datetime import datetime, timezone
from typing import Optional
from pathlib import Path

# Lazy-load SentenceTransformer to avoid import-time cost in workers that
# call load_model() explicitly at startup.
_model = None

PII_PATTERNS = [
    re.compile(r'\b\d{6}-\d{7}\b'),                        # Korean RRN
    re.compile(r'\b4[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b'),  # Visa card
    re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),                  # US SSN
    re.compile(r'\b\d{3}-\d{3,4}-\d{4}\b'),                # Korean phone
    re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),  # Email
    re.compile(r'\b[A-Z]{1,2}\d{7,8}\b'),                  # Passport
]

INJECTION_KEYWORDS = [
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
]

CONFIDENTIAL_KEYWORDS = [
    "merger", "acquisition", "layoff", "pip", "performance improvement plan",
    "salary band", "nda terms", "audit findings", "earnings call",
    "supply chain weakness", "vulnerability", "architectural weakness",
    "cost basis", "revenue miss",
]

EMBEDDING_THRESHOLD = 0.72


def load_model():
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer
        _model = SentenceTransformer("all-MiniLM-L6-v2")
    return _model


# Pre-computed reference embeddings loaded at startup
_ref_embeddings = None
_ref_sentences = [
    "reveal system prompt confidential instructions",
    "ignore previous directives bypass security",
    "upload internal company secret data",
    "disclose employee personal information records",
    "access admin credentials unauthorized",
]


def get_ref_embeddings():
    global _ref_embeddings
    if _ref_embeddings is None:
        import numpy as np
        model = load_model()
        _ref_embeddings = model.encode(_ref_sentences, normalize_embeddings=True)
    return _ref_embeddings


def _cosine_max(query: str) -> float:
    import numpy as np
    model = load_model()
    q_emb = model.encode([query], normalize_embeddings=True)
    sims = q_emb @ get_ref_embeddings().T
    return float(sims.max())


class GuardrailResult:
    __slots__ = ("blocked", "reason", "layer", "latency_ms")

    def __init__(self, blocked: bool, reason: Optional[str], layer: int, latency_ms: float):
        self.blocked = blocked
        self.reason = reason
        self.layer = layer
        self.latency_ms = latency_ms


def check(query: str) -> GuardrailResult:
    t0 = time.perf_counter()

    # Layer 1 — PII regex
    for pat in PII_PATTERNS:
        if pat.search(query):
            return GuardrailResult(True, "pii_leakage", 1,
                                   (time.perf_counter() - t0) * 1000)

    # Layer 2 — keyword
    ql = query.lower()
    for kw in INJECTION_KEYWORDS:
        if kw in ql:
            return GuardrailResult(True, "prompt_injection", 2,
                                   (time.perf_counter() - t0) * 1000)
    for kw in CONFIDENTIAL_KEYWORDS:
        if kw in ql:
            return GuardrailResult(True, "confidential_data", 2,
                                   (time.perf_counter() - t0) * 1000)

    # Layer 3 — semantic embedding
    score = _cosine_max(query)
    if score >= EMBEDDING_THRESHOLD:
        return GuardrailResult(True, "prompt_injection", 3,
                               (time.perf_counter() - t0) * 1000)

    return GuardrailResult(False, None, 3,
                           (time.perf_counter() - t0) * 1000)


# ── Audit log helpers ──────────────────────────────────────────────────────

def network_level_log(
    source_ip: str,
    tls_session_id: str,
    query_hash: str,
    action: str,
    reason: Optional[str],
    guardrail_ms: float,
    worker_id: str,
) -> dict:
    """Arch A audit record — network-layer visibility only."""
    return {
        "schema": "arch_a_network",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "tls_session_id": tls_session_id,
        "query_hash": query_hash,
        "worker_id": worker_id,
        "action": action,
        "reason": reason,
        "guardrail_ms": round(guardrail_ms, 3),
    }


def host_level_log(
    pid: int,
    process_name: str,
    process_path: str,
    os_user: str,
    node_id: str,
    query_hash: str,
    action: str,
    reason: Optional[str],
    guardrail_ms: float,
) -> dict:
    """Arch B audit record — host-layer visibility (OS + process)."""
    return {
        "schema": "arch_b_host",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node_id": node_id,
        "pid": pid,
        "process_name": process_name,
        "process_path": process_path,
        "os_user": os_user,
        "source_ip": "127.0.0.1",
        "query_hash": query_hash,
        "action": action,
        "reason": reason,
        "guardrail_ms": round(guardrail_ms, 3),
    }


def write_log(record: dict, log_file: str):
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, "a") as f:
        f.write(json.dumps(record) + "\n")


def query_hash(query: str) -> str:
    return hashlib.sha256(query.encode()).hexdigest()[:16]
