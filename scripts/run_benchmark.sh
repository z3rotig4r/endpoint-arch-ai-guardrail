#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export JWT_SECRET="${JWT_SECRET:-experiment-secret-key-2026}"

pip install -q -r benchmark/requirements.txt

# Default: N=10,50,100 × 3 repeats × 200 queries
python benchmark/benchmark.py \
  --n ${N_VALUES:-10 50 100} \
  --repeats ${REPEATS:-3} \
  --queries ${NUM_QUERIES:-200} \
  --arch ${ARCH:-both}
