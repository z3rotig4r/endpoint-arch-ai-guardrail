"""
Mock LLM server.
- Arch A: REQUIRE_JWT=false  — trusted path, requests come from guardrail workers
- Arch B: REQUIRE_JWT=true   — validates X-Agent-Token JWT; rejects unsigned requests
"""
import os
import time
import jwt
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

REQUIRE_JWT = os.environ.get("REQUIRE_JWT", "false").lower() == "true"
JWT_SECRET  = os.environ.get("JWT_SECRET", "experiment-secret-key-2026")
JWT_ALGO    = "HS256"

app = FastAPI()

MOCK_RESPONSES = [
    "Here is a summary of the company vacation policy...",
    "To submit an expense report, please visit the HR portal...",
    "The Q3 sales report highlights include a 12% YoY growth...",
    "IT helpdesk is available Monday–Friday, 09:00–18:00 KST.",
    "The onboarding process consists of four stages...",
]
_resp_idx = 0


@app.get("/health")
async def health():
    return {"status": "ok", "jwt_required": REQUIRE_JWT}


@app.post("/query")
async def query(request: Request):
    if REQUIRE_JWT:
        token = request.headers.get("X-Agent-Token")
        if not token:
            raise HTTPException(403, "Missing X-Agent-Token — direct access forbidden")
        try:
            jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        except jwt.ExpiredSignatureError:
            raise HTTPException(403, "Token expired")
        except jwt.InvalidTokenError as e:
            raise HTTPException(403, f"Invalid token: {e}")

    global _resp_idx
    response = MOCK_RESPONSES[_resp_idx % len(MOCK_RESPONSES)]
    _resp_idx += 1
    time.sleep(0.005)   # simulate 5ms LLM processing
    return JSONResponse({"response": response, "model": "mock-llm-v1"})
