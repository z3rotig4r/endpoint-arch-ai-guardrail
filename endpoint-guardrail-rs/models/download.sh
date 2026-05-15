#!/usr/bin/env bash
# Download INT8 quantized all-MiniLM-L6-v2 and its tokenizer.
#
# Requirements: curl (or wget)
# Output files:
#   models/tokenizer.json          BERT WordPiece tokenizer config
#   models/model_quantized.onnx   INT8 quantized ONNX model (~23 MB)
#
# Two options:
#   A) Download pre-built from optimum hub (fastest)
#   B) Export and quantize yourself with optimum-cli (requires Python)

set -euo pipefail
cd "$(dirname "$0")"

HF_BASE="https://huggingface.co"

echo "[1/2] Downloading tokenizer.json …"
curl -fL \
  "${HF_BASE}/sentence-transformers/all-MiniLM-L6-v2/resolve/main/tokenizer.json" \
  -o tokenizer.json

echo "[2/2] Downloading INT8 quantized ONNX model …"
# AVX-512 INT8 quantized model (~22 MB).
# Path changed from /onnx/model_quantized.onnx (404) to model_qint8_avx512.onnx as of 2025-05.
# Fallback: model_qint8_avx512_vnni.onnx (similar size, VNNI-optimized).
curl -fL \
  "${HF_BASE}/sentence-transformers/all-MiniLM-L6-v2/resolve/main/onnx/model_qint8_avx512.onnx" \
  -o model_quantized.onnx

echo ""
echo "Done! Model files:"
ls -lh tokenizer.json model_quantized.onnx

echo ""
echo "If the above URL fails, quantize manually:"
echo "  pip install optimum[onnxruntime]"
echo "  optimum-cli export onnx \\"
echo "    --model sentence-transformers/all-MiniLM-L6-v2 \\"
echo "    --task feature-extraction \\"
echo "    --quantize \\"
echo "    models/"
echo "  mv models/model_quantized.onnx models/model_quantized.onnx"
