#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[build] guardrail_worker"
docker build -t ai-exp/guardrail-worker:latest ./backend/guardrail_worker

echo "[build] mock_llm"
docker build -t ai-exp/mock-llm:latest ./backend/mock_llm

echo "[build] mock_client"
docker build -t ai-exp/mock-client:latest ./endpoint/mock_client

echo "[build] user_node"
docker build -t ai-exp/user-node:latest ./endpoint/user_node

echo "All images built."
