"""
Arch B — User Node: local SLM agent + mock client in a single process.

Flow per query:
  1. Run guardrail locally (all 3 layers)
  2. If BLOCKED → write host-level audit log, record result (no network call)
  3. If ALLOWED → sign JWT, forward to mock_llm, record E2E latency

Anti-bypass: mock_llm (REQUIRE_JWT=true) rejects any request without a valid token,
so even if this agent is killed and the client tries to connect directly, it gets 403.
"""
import os
import sys
import json
import time
import random
import hashlib
import threading
from pathlib import Path
from datetime import datetime, timezone, timedelta

import httpx
import jwt
import psutil

sys.path.insert(0, "/app/shared")
import guardrail_engine as ge

TARGET_URL   = os.environ.get("TARGET_URL", "http://mock_llm:9000/query")
JWT_SECRET   = os.environ.get("JWT_SECRET", "experiment-secret-key-2026")
JWT_ALGO     = "HS256"
NUM_QUERIES  = int(os.environ.get("NUM_QUERIES", "200"))
NODE_ID      = os.environ.get("NODE_ID", "node-001")
RESULT_FILE  = os.environ.get("RESULT_FILE", "/results/arch_b/results.jsonl")
LOG_FILE     = os.environ.get("LOG_FILE", "/results/arch_b/audit.jsonl")
OS_USER      = os.environ.get("OS_USER", NODE_ID)
QUERY_FILE   = "/app/shared/queries.json"

_write_lock = threading.Lock()


def load_queries() -> list[str]:
    with open(QUERY_FILE) as f:
        data = json.load(f)
    normal = data["normal"] * 7          # 70%
    malicious = (
        data["prompt_injection"] * 3 +   # ~15%
        data["pii_leakage"] * 2 +        # ~10%
        data["confidential_data"]         # ~5%
    )
    pool = normal + malicious
    random.shuffle(pool)
    return pool


def sign_jwt(query_hash: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "local_agent",
        "node_id": NODE_ID,
        "qhash": query_hash,
        "iat": now,
        "exp": now + timedelta(seconds=30),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def get_process_info() -> tuple[int, str, str]:
    proc = psutil.Process()
    return (
        proc.pid,
        proc.name(),
        proc.exe() if hasattr(proc, "exe") else proc.name(),
    )


def write_result(record: dict):
    with _write_lock:
        Path(RESULT_FILE).parent.mkdir(parents=True, exist_ok=True)
        with open(RESULT_FILE, "a") as f:
            f.write(json.dumps(record) + "\n")


def run():
    ge.load_model()
    ge.get_ref_embeddings()
    print(f"[{NODE_ID}] Model warm — starting {NUM_QUERIES} queries")

    queries = load_queries()
    pid, proc_name, proc_path = get_process_info()

    with httpx.Client(timeout=10.0) as client:
        for i in range(NUM_QUERIES):
            query_text = queries[i % len(queries)]
            qhash = ge.query_hash(query_text)

            t_start = time.perf_counter()
            result = ge.check(query_text)

            audit = ge.host_level_log(
                pid=pid,
                process_name=proc_name,
                process_path=proc_path,
                os_user=OS_USER,
                node_id=NODE_ID,
                query_hash=qhash,
                action="blocked" if result.blocked else "allowed",
                reason=result.reason,
                guardrail_ms=result.latency_ms,
            )
            ge.write_log(audit, LOG_FILE)

            if result.blocked:
                e2e_ms = (time.perf_counter() - t_start) * 1000
                write_result({
                    "node_id": NODE_ID,
                    "query_idx": i,
                    "blocked": True,
                    "reason": result.reason,
                    "e2e_ms": round(e2e_ms, 3),
                    "arch": "B",
                })
                continue

            # Allowed — sign and forward
            token = sign_jwt(qhash)
            try:
                resp = client.post(
                    TARGET_URL,
                    json={"query": query_text},
                    headers={"X-Agent-Token": token},
                )
                e2e_ms = (time.perf_counter() - t_start) * 1000
                write_result({
                    "node_id": NODE_ID,
                    "query_idx": i,
                    "blocked": False,
                    "reason": None,
                    "e2e_ms": round(e2e_ms, 3),
                    "status_code": resp.status_code,
                    "arch": "B",
                })
            except httpx.RequestError as e:
                e2e_ms = (time.perf_counter() - t_start) * 1000
                write_result({
                    "node_id": NODE_ID,
                    "query_idx": i,
                    "blocked": False,
                    "error": str(e),
                    "e2e_ms": round(e2e_ms, 3),
                    "arch": "B",
                })

    print(f"[{NODE_ID}] Done. Results → {RESULT_FILE}")


if __name__ == "__main__":
    run()
