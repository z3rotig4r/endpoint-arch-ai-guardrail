"""
Arch A — Central guardrail worker (FastAPI + Uvicorn async).
Three instances run behind Nginx least_conn load balancer.
Model is loaded ONCE at startup and reused across all requests.
"""
import os
import asyncio
import httpx
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

sys.path.insert(0, "/app/shared")
import guardrail_engine as ge

MOCK_LLM_URL = os.environ.get("MOCK_LLM_URL", "http://mock_llm:9000")
LOG_FILE = os.environ.get("LOG_FILE", "/results/arch_a/audit.jsonl")
WORKER_ID = os.environ.get("WORKER_ID", "1")

_executor = ThreadPoolExecutor(max_workers=4)
_http_client: httpx.AsyncClient = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _http_client
    # Warm up model in thread pool — runs once at startup
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(_executor, ge.load_model)
    await loop.run_in_executor(_executor, ge.get_ref_embeddings)
    _http_client = httpx.AsyncClient(base_url=MOCK_LLM_URL, timeout=8.0)
    yield
    await _http_client.aclose()


app = FastAPI(lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "ok", "worker": WORKER_ID}


@app.post("/query")
async def query(request: Request):
    body = await request.json()
    text = body.get("query", "")
    if not text:
        raise HTTPException(400, "query field required")

    client_ip = request.headers.get("X-Real-IP", request.client.host)
    # Nginx passes real IP; use a synthetic TLS session ID for demo
    tls_session = request.headers.get("X-Forwarded-For", client_ip).replace(",", "_")
    qhash = ge.query_hash(text)

    # Run CPU-bound guardrail in thread pool — keeps event loop free
    loop = asyncio.get_event_loop()
    result: ge.GuardrailResult = await loop.run_in_executor(
        _executor, ge.check, text
    )

    record = ge.network_level_log(
        source_ip=client_ip,
        tls_session_id=tls_session,
        query_hash=qhash,
        action="blocked" if result.blocked else "allowed",
        reason=result.reason,
        guardrail_ms=result.latency_ms,
        worker_id=WORKER_ID,
    )
    # Synchronous write — fast I/O, keeps log complete even on container shutdown
    ge.write_log(record, LOG_FILE)

    if result.blocked:
        return JSONResponse(
            status_code=403,
            content={"blocked": True, "reason": result.reason,
                     "guardrail_ms": result.latency_ms},
        )

    # Forward to mock LLM
    try:
        llm_resp = await _http_client.post(
            "/query",
            json={"query": text},
            headers={"X-Worker-Id": WORKER_ID},
        )
        return JSONResponse(content=llm_resp.json(), status_code=llm_resp.status_code)
    except httpx.RequestError as e:
        raise HTTPException(502, f"LLM unreachable: {e}")
