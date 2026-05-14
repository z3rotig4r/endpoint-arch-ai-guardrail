"""
Arch A mock client — sends queries directly to Nginx (no local guardrail).
Used to generate load for the centralized architecture benchmark.
"""
import os
import sys
import json
import time
import random
import threading
from pathlib import Path

import httpx

sys.path.insert(0, "/app/shared")
import guardrail_engine as ge

TARGET_URL  = os.environ.get("TARGET_URL", "http://nginx:80/query")
NUM_QUERIES = int(os.environ.get("NUM_QUERIES", "200"))
NODE_ID     = os.environ.get("NODE_ID", "client-001")
RESULT_FILE = os.environ.get("RESULT_FILE", "/results/arch_a/results.jsonl")
QUERY_FILE  = "/app/shared/queries.json"

_write_lock = threading.Lock()


def load_queries() -> list[str]:
    with open(QUERY_FILE) as f:
        data = json.load(f)
    normal = data["normal"] * 7
    malicious = (
        data["prompt_injection"] * 3 +
        data["pii_leakage"] * 2 +
        data["confidential_data"]
    )
    pool = normal + malicious
    random.shuffle(pool)
    return pool


def write_result(record: dict):
    with _write_lock:
        Path(RESULT_FILE).parent.mkdir(parents=True, exist_ok=True)
        with open(RESULT_FILE, "a") as f:
            f.write(json.dumps(record) + "\n")


def run():
    queries = load_queries()
    print(f"[{NODE_ID}] Starting {NUM_QUERIES} queries → {TARGET_URL}")

    with httpx.Client(timeout=10.0) as client:
        for i in range(NUM_QUERIES):
            query_text = queries[i % len(queries)]
            t_start = time.perf_counter()
            try:
                resp = client.post(TARGET_URL, json={"query": query_text})
                e2e_ms = (time.perf_counter() - t_start) * 1000
                body = resp.json()
                write_result({
                    "node_id": NODE_ID,
                    "query_idx": i,
                    "blocked": resp.status_code == 403,
                    "reason": body.get("reason"),
                    "e2e_ms": round(e2e_ms, 3),
                    "status_code": resp.status_code,
                    "arch": "A",
                })
            except httpx.RequestError as e:
                e2e_ms = (time.perf_counter() - t_start) * 1000
                write_result({
                    "node_id": NODE_ID,
                    "query_idx": i,
                    "error": str(e),
                    "e2e_ms": round(e2e_ms, 3),
                    "arch": "A",
                })

    print(f"[{NODE_ID}] Done → {RESULT_FILE}")


if __name__ == "__main__":
    run()
